#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify two bounded HIA substring entries against the exact pinned Linux C."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_primitives_native as native
import linux_substring_v1_cases as catalog
from hia_link_views_support import GuardedView

ROOT = native.ROOT
SOURCE = ROOT / "src/linux_substring_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-substring-v1-abi.json"
REFERENCE = ROOT / "tests/linux_reference/bitmap_replace_locked/lib/string.c"
REFERENCE_LOCK = ROOT / "compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json"
EXPORTS = {"native_linux_" + name + "_v1": dict(parameters=params, effects=10)
           for name, params in catalog.SIGNATURES.items()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class Buffer:
    def __init__(self, payload, alignment=0):
        self.offset = 32 + alignment
        self.initial = b"\xa5" * self.offset + payload + b"\x5a" * 32
        self.storage = (C.c_ubyte * len(self.initial)).from_buffer_copy(self.initial)
        self.address = C.addressof(self.storage) + self.offset
        self.length = len(payload)

    def complete(self):
        return bytes(self.storage)


def buffers(payloads, index, alias):
    result = [Buffer(data, (index + role * 3) % 8) for role, data in enumerate(payloads)]
    if alias:
        native.require(len(result) == 2 and payloads[0] == payloads[1], "Invalid alias catalog")
        result[1] = result[0]
    return result


def arguments(roots, scalars):
    return [item for root in roots for item in (root.address, root.length)] + scalars


def observation(index, name, payloads, scalars, alias, value, roots):
    return dict(index=index, name=name, scalars=scalars, alias=alias, result=value,
                inputs=[native.sha(data) for data in payloads], complete_roots_hex=[root.complete().hex() for root in roots])


def expected_observation(index, name, payloads, scalars, alias):
    return observation(index, name, payloads, scalars, alias, catalog.model(name, payloads, scalars),
                       buffers(payloads, index, alias))


def reference_text():
    raw = REFERENCE.read_bytes()
    lock = json.loads(REFERENCE_LOCK.read_bytes())
    row, = [item for item in lock["files"] if item["upstream_path"] == "lib/string.c"]
    native.require(len(raw) == row["bytes"] and native.sha(raw) == row["sha256"], "Changed pinned Linux string.c")
    definitions = []
    for signature in (r"size_t strlen", r"__visible int memcmp", r"char \*strstr", r"char \*strnstr"):
        found = re.findall(r"(?m)^" + signature + r"\([^\n]*\)\n\{[\s\S]*?^\}\n", raw.decode())
        native.require(len(found) == 1, "Missing exact Linux definition: " + signature)
        definitions.append(found[0])
    prefix = "#include <stddef.h>\n#define __visible\n" + "".join(
        "#define " + name + " oracle_" + name + "\n" for name in ("strlen", "memcmp", *catalog.SIGNATURES))
    return prefix + "\n".join(definitions), lock


def linux_reference(output):
    text, lock = reference_text()
    source, library = output / "linux-reference.c", output / "linux-reference.so"
    source.write_text(text)
    cc = shutil.which("cc")
    if cc: cc = str(Path(cc).resolve())
    native.require(cc is not None, "C compiler required for Linux oracle")
    argv = [cc, "-std=gnu11", "-O2", "-fno-builtin", "-fno-tree-loop-distribute-patterns", "-shared", "-fPIC", "-Wl,-Bsymbolic",
            "-Wl,-z,noexecstack", "-o", str(library), str(source)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    (output / "linux-reference.stdout").write_bytes(result.stdout)
    (output / "linux-reference.stderr").write_bytes(result.stderr)
    native.require(result.returncode == 0 and not result.stderr, "Linux oracle compile failed")
    loaded = C.CDLL(str(library))
    for name in catalog.SIGNATURES:
        fn = getattr(loaded, "oracle_" + name)
        fn.argtypes = [C.c_void_p, C.c_void_p] + ([C.c_size_t] if name == "strnstr" else [])
        fn.restype = C.c_void_p
    return loaded, dict(source=native.identity(REFERENCE), lock=native.identity(REFERENCE_LOCK),
                        extracted=native.identity(source), library=native.identity(library),
                        compiler=native.identity(cc), argv=argv, upstream_commit=lock["commit"], exit_code=result.returncode,
                        stdout=native.identity(output / "linux-reference.stdout"), stderr=native.identity(output / "linux-reference.stderr"))


def compare_linux(library, name, data, scalars, alias, index, expected):
    roots = buffers(data, index, alias)
    fn = getattr(library, "oracle_" + name)
    value = fn(roots[0].address, roots[1].address, *scalars)
    value = catalog.MASK if value is None else value - roots[0].address
    native.require(value == expected and all(root.complete() == root.initial for root in roots),
                   f"Linux return or complete root differs: {index} {name}")


def protected_worker(report_path):
    loaded = native.Loaded(json.loads(Path(report_path).read_bytes()))
    rows = []
    for index, (name, data, scalars, alias) in enumerate(catalog.protected_cases()):
        unique = [GuardedView(payload, readonly=True, guard_end=True) for payload in data[:1 if alias else len(data)]]
        roots = [unique[0], unique[0]] if alias else unique
        try:
            value = loaded["native_linux_" + name + "_v1"](*arguments(roots, scalars))
            native.require(value == catalog.model(name, data, scalars), "Protected native return differs")
            rows.append(dict(index=index, name=name, scalars=scalars, alias=alias, result=value,
                             roots=[root.check(payload) for root, payload in zip(roots, data)]))
        finally:
            for root in unique:
                root.close()
    pointers = []
    for name, lengths, scalars, expected in catalog.pointer_cases():
        argv = [item for length in lengths for item in (0, length)] + scalars
        value = loaded["native_linux_" + name + "_v1"](*argv)
        native.require(value == expected, "Inaccessible-pointer admission differs")
        pointers.append(dict(name=name, lengths=lengths, scalars=scalars, result=value))
    loaded.check()
    print(json.dumps(dict(status="PASS", observations=rows, pointer_refusals=pointers)))


def verify_protected(process):
    native.require(process["exit_code"] == 0, "Protected process failed")
    for key in ("stdout", "stderr"):
        native.require(native.identity(process[key]["path"]) == process[key], "Changed protected " + key)
    native.require(not Path(process["stderr"]["path"]).read_bytes(), "Protected diagnostics")
    data = json.loads(Path(process["stdout"]["path"]).read_bytes())
    native.require(data["status"] == "PASS", "Incomplete protected observations")
    expected = list(catalog.protected_cases())
    native.require(len(data["observations"]) == len(expected), "Protected count differs")
    for index, (case, row) in enumerate(zip(expected, data["observations"])):
        name, payloads, scalars, alias = case
        fields = dict(index=index, name=name, scalars=scalars, alias=alias, result=catalog.model(name, payloads, scalars))
        native.require(canonical({key: row[key] for key in fields}) == canonical(fields) and len(row["roots"]) == len(payloads),
                       "Protected call differs")
        for payload, observed in zip(payloads, row["roots"]):
            size = ((len(payload) + 64 + 4095) // 4096) * 4096
            digest = native.sha(b"\xa5" * (size - len(payload)) + payload)
            native.require(observed == dict(logical_bytes=len(payload), mapped_bytes=size, readonly_mapping=True,
                initial_complete_mapping_sha256=digest, observed_complete_mapping_sha256=digest,
                expected_complete_mapping_sha256=digest, complete_mapping_matches=True,
                payload_hex=payload.hex(), canaries_unchanged=True, exact_logical_end_has_prot_none_page=True),
                "Protected complete mapping differs")
    pointers = [dict(name=name, lengths=lengths, scalars=scalars, result=result)
                for name, lengths, scalars, result in catalog.pointer_cases()]
    native.require(canonical(data["pointer_refusals"]) == canonical(pointers), "Pointer catalog differs")
    return len(expected) + len(pointers)


def controls(output, args):
    original = SOURCE.read_text()
    rows = []
    for name, before, after, entry, payloads, scalars in catalog.CONTROLS:
        native.require(original.count(before) == 1, "Changed control site")
        source = output / (name + ".hepta")
        source.write_text(original.replace(before, after))
        built = native.build(output / name, source, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        loaded = native.Loaded(built)
        roots = buffers(payloads, 0, False)
        value = loaded["native_linux_" + entry + "_v1"](*arguments(roots, scalars))
        expected = catalog.model(entry, payloads, scalars)
        native.require(value != expected and all(root.complete() == root.initial for root in roots),
                       "Compiled incorrect implementation not detected")
        loaded.check()
        rows.append(dict(name=name, entry=entry, actual_result=value, expected_result=expected,
                         complete_roots_hex=[root.complete().hex() for root in roots],
                         build_report=native.identity(output / name / "report.json"), detected=True, native_calls=1))
    return rows


def verify_report(report):
    for key in ("guest_executions", "native_calls", "linux_oracle_calls", "alias_calls", "protected_calls"):
        native.require(type(report[key]) is int and report[key] >= 0, "Invalid numeric execution field")
    native.require(report["schema"] == "heptakernel.linux-substring-v1-native.v1" and report["status"] == "PASS",
                   "Incomplete substring qualification")
    native.require(report["guest_executions"] == 0 and report["default_runtime_integrated"] is False and
                   report["full_linux_acceptance"] == "HOLD", "Changed qualification scope")
    for key, source in (("runner", __file__), ("cases", catalog.__file__), ("contract", CONTRACT)):
        native.require(report[key] == native.identity(source), "Changed " + key)
    for key in ("build_report", "journal", "protected_process"):
        native.require(native.identity(report[key]["path"]) == report[key], "Changed " + key)
    native.require(report["all_roots_and_guards_compared"] is True and report["loaded_text_unchanged"] is True,
                   "Incomplete native observation")
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    native.require(built["source"] == native.identity(SOURCE) and built["exports"] == EXPORTS, "Wrong substring subject")
    native.verify_build(built)
    counts, oracle_calls, alias_calls = Counter(), 0, 0
    with gzip.open(report["journal"]["path"], "rt") as stream:
        for index, (name, roots, scalars, alias) in enumerate(catalog.cases()):
            row = json.loads(next(stream))
            native.require(canonical(row) == canonical(expected_observation(index, name, roots, scalars, alias)), "Saved observation differs")
            counts[name] += 1
            oracle_calls += row["result"] != catalog.INVALID
            alias_calls += alias
        native.require(stream.read() == "", "Trailing saved observation")
    native.require(report["native_calls_by_function"] == dict(counts) and
                   report["native_calls"] == sum(counts.values()) and report["linux_oracle_calls"] == oracle_calls and
                   report["alias_calls"] == alias_calls, "Wrong native totals")
    oracle = report["linux_reference"]
    native.require(oracle["source"] == native.identity(REFERENCE) and oracle["lock"] == native.identity(REFERENCE_LOCK),
                   "Wrong Linux oracle")
    for key in ("source", "lock", "extracted", "library", "compiler", "stdout", "stderr"):
        native.require(native.identity(oracle[key]["path"]) == oracle[key], "Changed oracle " + key)
    reference, lock = reference_text()
    native.require(Path(oracle["extracted"]["path"]).read_text() == reference and
                   oracle["upstream_commit"] == lock["commit"], "Oracle differs from exact pinned definitions")
    native.require(type(oracle["exit_code"]) is int and oracle["exit_code"] == 0 and
                   not Path(oracle["stderr"]["path"]).read_bytes(), "Oracle compile failed")
    protected = verify_protected(json.loads(Path(report["protected_process"]["path"]).read_bytes()))
    native.require(report["protected_calls"] == protected, "Wrong protected total")
    native.require(len(report["controls"]) == len(catalog.CONTROLS), "Missing compiled control")
    for plan, row in zip(catalog.CONTROLS, report["controls"]):
        name, before, after, entry, payloads, scalars = plan
        build_row = row["build_report"]
        native.require(native.identity(build_row["path"]) == build_row, "Changed control build")
        controlled = json.loads(Path(build_row["path"]).read_bytes())
        native.verify_build(controlled)
        native.require(Path(controlled["source"]["path"]).read_text() == SOURCE.read_text().replace(before, after),
                       "Wrong compiled mutation")
        expected = catalog.model(entry, payloads, scalars)
        native.require(row["name"] == name and row["entry"] == entry and row["expected_result"] == expected and
                       type(row["actual_result"]) is int and row["actual_result"] != expected and
                       row["complete_roots_hex"] == [root.initial.hex() for root in buffers(payloads, 0, False)] and
                       row["detected"] is True and type(row["native_calls"]) is int and row["native_calls"] == 1, "Changed compiled-control observation")
    return dict(status="PASS", saved_observations=sum(counts.values()), linux_oracle_observations=oracle_calls,
                alias_observations=alias_calls, protected_observations=protected,
                compiled_incorrect_observations=len(catalog.CONTROLS),
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.linux-substring-v1-native.v1", status="FAIL", output=str(output),
                  runner=native.identity(__file__), cases=native.identity(catalog.__file__), contract=native.identity(CONTRACT),
                  guest_executions=0, default_runtime_integrated=False, full_linux_acceptance="HOLD")
    try:
        native.require(catalog.fixed_facts() == 12, "Independent literal facts differ")
        contract = json.loads(CONTRACT.read_bytes())
        native.require(contract["exports"] == EXPORTS and contract["invalid_result"] == catalog.INVALID and
                       contract["search_not_found"] == catalog.MASK, "Contract mismatch")
        built = native.build(output / "build", SOURCE, EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        loaded = native.Loaded(built)
        oracle, report["linux_reference"] = linux_reference(output)
        counts, oracle_count, alias_count = Counter(), 0, 0
        journal = output / "observations.jsonl.gz"
        with gzip.open(journal, "xt") as stream:
            for index, (name, data, scalars, alias) in enumerate(catalog.cases()):
                roots = buffers(data, index, alias)
                expected = catalog.model(name, data, scalars)
                actual = loaded["native_linux_" + name + "_v1"](*arguments(roots, scalars))
                native.require(actual == expected and all(root.complete() == root.initial for root in roots),
                               f"Native result/root differs: {index} {name}")
                if expected != catalog.INVALID:
                    compare_linux(oracle, name, data, scalars, alias, index, expected)
                    oracle_count += 1
                stream.write(json.dumps(observation(index, name, data, scalars, alias, actual, roots),
                                        separators=(",", ":")) + "\n")
                counts[name] += 1
                alias_count += alias
        loaded.check()
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(output / "build/report.json")]
        result = subprocess.run(argv, capture_output=True, timeout=180)
        (output / "protected.stdout").write_bytes(result.stdout)
        (output / "protected.stderr").write_bytes(result.stderr)
        process = dict(argv=argv, exit_code=result.returncode, stdout=native.identity(output / "protected.stdout"),
                       stderr=native.identity(output / "protected.stderr"))
        native.save(output / "protected-process.json", process)
        protected = verify_protected(process)
        report["controls"] = controls(output, args)
        report.update(status="PASS", native_calls=sum(counts.values()), native_calls_by_function=dict(counts),
            linux_oracle_calls=oracle_count, alias_calls=alias_count, protected_calls=protected,
            journal=native.identity(journal), protected_process=native.identity(output / "protected-process.json"),
            all_roots_and_guards_compared=True, loaded_text_unchanged=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
                     ("status", "native_calls", "linux_oracle_calls", "protected_calls", "alias_calls")}))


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
