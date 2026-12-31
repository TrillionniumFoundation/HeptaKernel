#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute four HIA bit-reversal exports against unchanged pinned Linux C."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_bitrev_v1 as author
import hia_primitives_native as native
import linux_bitrev_v1_cases as catalog

LOCK = ROOT / "compatibility/native-linux-bitrev-v1-linux-source-lock.json"
REFERENCE = ROOT / "tests/linux_reference"
SCHEMA = "heptakernel.linux-bitrev-native.v1"
ORACLES = tuple("oracle_" + prefix + "bitrev" + name
                for prefix in ("", "constant_") for name in author.WIDTHS)


def require(value, message):
    if not value:
        raise ValueError(message)


def strict(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def save(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def sources():
    paths = {Path(__file__).resolve(), Path(author.__file__).resolve(),
             Path(catalog.__file__).resolve(), Path(native.__file__).resolve(),
             author.SOURCE, author.ABI, LOCK,
             ROOT / "tests/replay_linux_bitrev_v1.py", ROOT / "tools/linux_bitrev_v1.mk",
             ROOT / "docs/native-linux-bitrev-v1.md", native.prelink.LOCK_PATH,
             native.prelink.SOURCE, native.stack.POLICY, *native.disjoint.input_paths(),
             REFERENCE / "bitrev_v1.c"}
    paths.update((REFERENCE / "bitrev_v1_locked").rglob("*"))
    paths.update((REFERENCE / "bitrev_v1_shim").rglob("*"))
    pending = [path for path in paths if path.is_file() and path.suffix == ".py"]
    seen = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_text())):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and node.module else []
            for name in names:
                for directory in (ROOT / "tests", ROOT / "tools"):
                    dependency = directory / (name.split(".")[0] + ".py")
                    if dependency.is_file() and dependency not in seen:
                        paths.add(dependency)
                        pending.append(dependency)
    return sorted(path for path in paths if path.is_file())


def source_identities():
    return {str(path.relative_to(ROOT)): native.identity(path) for path in sources()}


def reference_sources():
    lock = strict(LOCK.read_bytes())
    require(lock["repository"] == "gregkh/linux" and lock["commit"] == author.LINUX_COMMIT,
            "Linux reference commit differs")
    require({row["upstream_path"] for row in lock["files"]} ==
            set(author.contract()["reference"]["paths"]), "Linux reference file set differs")
    paths = []
    for row in [*lock["files"], *lock["host_files"]]:
        path = ROOT / row["local_path"]
        raw = path.read_bytes()
        require(len(raw) == row["bytes"] and native.sha(raw) == row["sha256"],
                "Reference file changed: " + row["local_path"])
        if "git_blob" in row:
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            require(actual == row["git_blob"], "Original Linux Git blob differs")
        paths.append(path)
    return paths


def linux_reference(output):
    output.mkdir()
    files = reference_sources()
    for source in files:
        target = output / source.relative_to(REFERENCE)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.read_bytes())
    compiler = shutil.which("gcc")
    require(compiler is not None, "GNU C compiler required")
    library = output / "linux-bitrev.so"
    argv = [compiler, "-std=gnu11", "-O2", "-fPIC", "-fvisibility=hidden", "-fno-builtin",
            "-fno-stack-protector", "-fno-strict-aliasing", "-nostdlib", "-shared",
            "-Wl,--no-undefined", "-Wl,-Bsymbolic", "-Wl,--build-id=none", "-Wl,-z,noexecstack",
            "-I" + str(output / "bitrev_v1_shim"), "-I" + str(output / "bitrev_v1_locked/include"),
            str(output / "bitrev_v1.c"), "-o", str(library)]
    result = subprocess.run(argv, capture_output=True, timeout=60)
    (output / "build.stdout").write_bytes(result.stdout)
    (output / "build.stderr").write_bytes(result.stderr)
    save(output / "build.json", dict(argv=argv, exit_code=result.returncode,
                                     compiler=native.identity(compiler)))
    require(result.returncode == 0 and not result.stderr, "Original Linux C compilation failed")
    parsed = native.inspect_oracle_library(library, ORACLES)
    loaded = C.CDLL(str(library))
    for name in ORACLES:
        function = getattr(loaded, name)
        function.argtypes = [C.c_uint64]
        function.restype = C.c_uint64
    text = parsed["sections"][".text"]
    first = ORACLES[0]
    address = C.cast(getattr(loaded, first), C.c_void_p).value - \
              parsed["symbols"][first]["value"] + text["address"]
    require(C.string_at(address, text["size"]) == text["data"], "Loaded C text differs")
    (output / "loaded.before.text").write_bytes(C.string_at(address, text["size"]))
    return loaded, address, text, native.identity(library)


def verify_report(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Incomplete bitrev campaign")
    author.check()
    reference_sources()
    require(report["inputs"] == source_identities(), "Qualification input closure differs")
    output = Path(report["output"])
    for name, row in report["artifacts"].items():
        require(native.identity(output / name) == row, "Saved artifact changed: " + name)
    for name in report["inputs"]:
        require((output / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes(),
                "Saved source differs: " + name)
    build = strict((output / "build/report.json").read_bytes())
    native.verify_build(build)
    require(build["source"] == native.identity(author.SOURCE) and build["exports"] == author.EXPORTS,
            "Wrong qualified HIA source or exports")
    require(report["build_report"] == native.identity(output / "build/report.json"), "Build receipt differs")
    native.inspect_oracle_library(output / "linux-reference/linux-bitrev.so", ORACLES)
    require(report["linux_library"] == native.identity(output / "linux-reference/linux-bitrev.so"),
            "Linux library differs")
    for stem in ("loaded-hia", "linux-reference/loaded"):
        require((output / (stem + ".before.text")).read_bytes() ==
                (output / (stem + ".after.text")).read_bytes(), "Loaded text changed")
    counts, families, count, ids = Counter(), Counter(), 0, set()
    with gzip.open(output / "observations.jsonl.gz", "rt", encoding="utf-8") as observations:
        for index, case in enumerate(catalog.cases()):
            require(case["id"] not in ids, "Duplicate catalog ID")
            ids.add(case["id"])
            line = observations.readline()
            require(bool(line), "Missing native observation")
            row = strict(line)
            wanted = catalog.expected(case["name"], case["value"])
            require(row == dict(index=index, **case, model=wanted, hia=wanted,
                                linux_generic=wanted, linux_constant=wanted),
                    "Observation differs from complete independent catalog")
            counts[case["name"]] += 1
            families[case["family"]] += 1
            count += 1
        require(not observations.readline(), "Unexpected trailing native observation")
    require(report["native_calls"] == count and report["linux_calls"] == 2 * count,
            "Native or Linux call totals differ")
    require(report["by_export"] == dict(counts) and report["by_family"] == dict(families),
            "Coverage counts differ")
    require(len(report["controls"]) == len(catalog.controls()), "Incomplete incorrect-module campaign")
    for saved, case in zip(report["controls"], catalog.controls()):
        directory = output / "controls" / case["variant"]
        require(saved["case"] == case and saved["result"] != catalog.expected(case["name"], case["value"]),
                "Incorrect module was not detected")
        require((directory / "subject.hepta").read_bytes() == author.render(case["variant"]),
                "Incorrect-module source differs")
        control_build = strict((directory / "build/report.json").read_bytes())
        native.verify_build(control_build)
        require(control_build["source"] == native.identity(directory / "subject.hepta") and
                control_build["exports"] == author.EXPORTS, "Wrong incorrect-module build")
        require(saved["build_report"] == native.identity(directory / "build/report.json"),
                "Incorrect-module receipt differs")
    require(report["scope"] == dict(guest_calls=0, buffer_arguments=0,
                                    default_runtime_adopted=False, full_linux_acceptance="HOLD"),
            "Scope was overstated")
    return dict(status="PASS", native_calls=count, linux_calls=2 * count,
                incorrect_module_calls=len(report["controls"]), by_export=dict(counts),
                maximum_required_stack=max(row["required_stack_bytes"] for row in build["stack"].values()))


def campaign(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  scope=dict(guest_calls=0, buffer_arguments=0,
                             default_runtime_adopted=False, full_linux_acceptance="HOLD"))
    try:
        author.check()
        report["inputs"] = source_identities()
        for name in report["inputs"]:
            target = output / "source-inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        build = native.build(output / "build", author.SOURCE, author.EXPORTS,
                             args.core_compiler, args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        loaded = native.Loaded(build)
        (output / "loaded-hia.before.text").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        reference, c_address, c_text, report["linux_library"] = linux_reference(output / "linux-reference")
        counts, families, count, ids = Counter(), Counter(), 0, set()
        with gzip.open(output / "observations.jsonl.gz", "xt", encoding="utf-8") as stream:
            for index, case in enumerate(catalog.cases()):
                require(case["id"] not in ids, "Duplicate case ID")
                ids.add(case["id"])
                value, name = case["value"], case["name"]
                wanted = catalog.expected(name, value)
                actual = loaded["native_linux_bitrev" + name + "_v1"](value)
                generic = getattr(reference, "oracle_bitrev" + name)(value)
                constant = getattr(reference, "oracle_constant_bitrev" + name)(value)
                row = dict(index=index, **case, model=wanted, hia=actual,
                           linux_generic=generic, linux_constant=constant)
                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
                require(actual == generic == constant == wanted, "Bit-reversal mismatch: " + case["id"])
                counts[name] += 1
                families[case["family"]] += 1
                count += 1
        loaded.check()
        (output / "loaded-hia.after.text").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        require(C.string_at(c_address, c_text["size"]) == c_text["data"], "Loaded Linux text changed")
        (output / "linux-reference/loaded.after.text").write_bytes(C.string_at(c_address, c_text["size"]))
        report.update(native_calls=count, linux_calls=2 * count, by_export=dict(counts), by_family=dict(families))
        report["controls"] = []
        for case in catalog.controls():
            directory = output / "controls" / case["variant"]
            directory.mkdir(parents=True)
            subject = directory / "subject.hepta"
            subject.write_bytes(author.render(case["variant"]))
            control_build = native.build(directory / "build", subject, author.EXPORTS,
                                         args.core_compiler, args.disjoint_compiler_dir)
            incorrect = native.Loaded(control_build)
            actual = incorrect["native_linux_bitrev" + case["name"] + "_v1"](case["value"])
            incorrect.check()
            report["controls"].append(dict(case=case, result=actual,
                                            build_report=native.identity(directory / "build/report.json")))
            require(actual != catalog.expected(case["name"], case["value"]), "Incorrect HIA module escaped")
        require(report["inputs"] == source_identities(), "Source changed during qualification")
        report["artifacts"] = {str(path.relative_to(output)): native.identity(path)
                               for path in sorted(output.rglob("*")) if path.is_file()}
        report["status"] = "PASS"
        summary = verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    print(json.dumps(summary, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    campaign(parser.parse_args())


if __name__ == "__main__":
    main()
