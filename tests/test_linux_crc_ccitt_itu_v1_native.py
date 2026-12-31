#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify CCITT/ITU-T native calls, complete owners and retained CRC states."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import sys

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Native qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_crc_ccitt_itu_v1 as author
import hia_primitives_native as native
import linux_crc_ccitt_itu_v1_reference as reference
import linux_crc_ccitt_itu_v1_native_cases as catalog
from hia_python_imports import local_import_closure

SCHEMA = "heptakernel.linux-crc-ccitt-itu-native.v1"
require, strict, identity = native.require, reference.strict, native.identity
SCOPE = dict(guest_calls=0, default_runtime_integrated=False,
             actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")


def save(path, value):
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def source_inputs():
    paths = set(author.source_paths()) | set(reference.source_paths()) | set(native.disjoint.input_paths())
    paths.update((Path(__file__).resolve(), Path(catalog.__file__).resolve(),
                  ROOT / "tests/replay_linux_crc_ccitt_itu_v1.py",
                  ROOT / "tools/linux_crc_ccitt_itu_v1_native.mk",
                  ROOT / "docs/native-linux-crc-ccitt-itu-v1-qualification.md",
                  native.prelink.LOCK_PATH, native.prelink.SOURCE, native.stack.POLICY))
    paths |= local_import_closure(ROOT, [Path(__file__).resolve(), Path(catalog.__file__).resolve()])
    return {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}


def hname(profile, byte=False):
    return "native_linux_crc_" + profile + ("_byte" if byte else "") + "_v1"


def cname(profile, byte=False):
    return "oracle_crc_" + profile + ("_byte" if byte else "")


def c_library(report):
    path = report["library"]["path"]
    parsed = native.inspect_oracle_library(path, reference.EXPORTS)
    library = C.CDLL(path)
    for profile in catalog.PROFILES:
        for byte in (False, True):
            function = getattr(library, cname(profile, byte))
            function.argtypes = [C.c_uint16, C.c_uint8] if byte else [C.c_uint16, C.c_void_p, C.c_size_t]
            function.restype = C.c_uint16
    first = reference.EXPORTS[0]
    base = C.cast(getattr(library, first), C.c_void_p).value - parsed["symbols"][first]["value"]
    expected = {"text": (parsed["sections"][".text"]["address"], parsed["sections"][".text"]["data"])}
    for name, raw in reference.original_table_bytes().items():
        expected[name] = (parsed["symbols"][name]["value"], raw)
    def check():
        for name, (address, raw) in expected.items():
            require(C.string_at(base + address, len(raw)) == raw, "Loaded original C changed: " + name)
        return {name: C.string_at(base + address, len(raw)) for name, (address, raw) in expected.items()}
    check()
    return library, check


def write_record(stream, phase, case, **observed):
    row = dict(phase=phase, case=case, **observed)
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return row


def bulk_expected(case, raw=None):
    raw = catalog.owner() if raw is None else raw
    if case["nbytes"] > case["length"]:
        return catalog.REFUSAL, None
    wanted = catalog.checksum(case["profile"], case["raw_crc"],
                              raw[case.get("offset", 0):case.get("offset", 0) + case["nbytes"]])
    return wanted, wanted


def protected_call(case, loaded, library):
    require(mmap.PAGESIZE == 4096, "Protected corpus requires 4096-byte pages")
    region = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    sentinel = bytes((i * 37 + 11) & 255 for i in range(4096)); region[:] = sentinel
    backing = (C.c_ubyte * 4096).from_buffer(region); pointer = C.addressof(backing)
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes, libc.mprotect.restype = [C.c_void_p, C.c_size_t, C.c_int], C.c_int
            permission = mmap.PROT_READ if case["protection"] == "readonly" else 0
            if libc.mprotect(pointer, 4096, permission) != 0:
                os._exit(121)
            actual = loaded[hname(case["profile"])](pointer, case["length"], case["nbytes"], case["raw_crc"])
            other = getattr(library, cname(case["profile"]))(case["raw_crc"], pointer, case["nbytes"]) \
                    if case["nbytes"] <= case["length"] else None
            os.write(writer, json.dumps(dict(hia=actual, linux=other)).encode()); os._exit(0)
        except BaseException:
            os._exit(122)
    os.close(writer); _, status = os.waitpid(child, 0)
    payload = os.read(reader, 4096); os.close(reader)
    after = bytes(region); del backing; region.close()
    row = dict(case=case, wait_status=status, before=sentinel.hex(), after=after.hex(),
               result=strict(payload) if payload else None)
    check_protected(row, case)
    return row


def check_protected(row, case):
    sentinel = bytes((i * 37 + 11) & 255 for i in range(4096))
    require(row["case"] == case and row["before"] == row["after"] == sentinel.hex(), "Protected owner changed")
    status = row["wait_status"]
    if case["protection"] == "fault":
        require(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV and row["result"] is None,
                "Protected page did not fault for an admitted read")
    else:
        wanted, other = bulk_expected(case, sentinel)
        require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0 and
                row["result"] == dict(hia=wanted, linux=other), "Protected native return differs")


def observations(output, loaded, library):
    counts = Counter()
    with gzip.open(output / "observations.jsonl.gz", "xt", encoding="utf-8") as stream:
        for case in catalog.byte_cases():
            profile, crc, byte = case["profile"], case["raw_crc"], case["raw_byte"]
            actual = loaded[hname(profile, True)](crc, byte)
            other = getattr(library, cname(profile, True))(crc, byte)
            write_record(stream, "byte", case, hia=actual, linux=other)
            require(actual == other == catalog.update(profile, crc, byte), "Byte update differs: " + case["id"])
            counts.update(hia_byte=1, linux_byte=1)
        for case in catalog.bulk_cases():
            root = C.create_string_buffer(catalog.owner(), len(catalog.owner()))
            before = root.raw; pointer = C.addressof(root) + case["offset"]
            actual = loaded[hname(case["profile"])](pointer, case["length"], case["nbytes"], case["raw_crc"])
            require(root.raw == before, "HIA bulk call altered complete owner")
            other = getattr(library, cname(case["profile"]))(case["raw_crc"], pointer, case["nbytes"]) \
                    if case["nbytes"] <= case["length"] else None
            write_record(stream, "bulk", case, hia=actual, linux=other,
                         before=before.hex(), after=root.raw.hex())
            wanted, wanted_c = bulk_expected(case)
            require(actual == wanted and other == wanted_c and root.raw == before, "Bulk owner/result differs")
            counts.update(hia_bulk=1, linux_bulk=int(other is not None))
        for flow in catalog.flows():
            root = C.create_string_buffer(catalog.owner(), len(catalog.owner()))
            offset, hstate, cstate = 32, flow["initial"], flow["initial"]
            for step, count in enumerate(flow["chunks"]):
                case = dict(id=flow["id"] + f"/{step}", profile=flow["profile"], step=step,
                            offset=offset, length=1056 - offset, nbytes=count, raw_crc=hstate, c_raw_crc=cstate)
                before = root.raw; pointer = C.addressof(root) + offset
                actual = loaded[hname(flow["profile"])](pointer, case["length"], count, hstate)
                require(root.raw == before, "HIA stream call altered complete owner")
                other = getattr(library, cname(flow["profile"]))(cstate, pointer, count)
                write_record(stream, "stream", case, hia=actual, linux=other,
                             before=before.hex(), after=root.raw.hex())
                require(actual == other == bulk_expected(case)[0] and root.raw == before, "Retained CRC state differs")
                offset, hstate, cstate = offset + count, actual, other
                counts.update(hia_stream=1, linux_stream=1)
            whole = dict(id=flow["id"] + "/whole", profile=flow["profile"],
                         offset=32, length=1024, nbytes=1024, raw_crc=flow["initial"])
            before = root.raw
            actual = loaded[hname(flow["profile"])](C.addressof(root) + 32, 1024, 1024, flow["initial"])
            require(root.raw == before, "HIA whole-input call altered complete owner")
            other = getattr(library, cname(flow["profile"]))(flow["initial"], C.addressof(root) + 32, 1024)
            write_record(stream, "stream-whole", whole, hia=actual, linux=other,
                         before=before.hex(), after=root.raw.hex())
            require(actual == other == hstate == cstate and root.raw == catalog.owner(), "Streaming/whole comparison differs")
            counts.update(hia_stream=1, linux_stream=1)
    return counts


def replay_observations(output):
    counts = Counter()
    with gzip.open(output / "observations.jsonl.gz", "rt", encoding="utf-8") as stream:
        def take(phase, case, expected, memory=False):
            line = stream.readline(); require(bool(line), "Missing native observation")
            wanted = dict(phase=phase, case=case, hia=expected[0], linux=expected[1])
            if memory:
                wanted.update(before=catalog.owner().hex(), after=catalog.owner().hex())
            require(strict(line) == wanted, "Saved result, complete owner or exact schedule differs: " + case["id"])
        for case in catalog.byte_cases():
            wanted = catalog.update(case["profile"], case["raw_crc"], case["raw_byte"])
            take("byte", case, (wanted, wanted)); counts.update(hia_byte=1, linux_byte=1)
        for case in catalog.bulk_cases():
            wanted = bulk_expected(case); take("bulk", case, wanted, True)
            counts.update(hia_bulk=1, linux_bulk=int(wanted[1] is not None))
        for flow in catalog.flows():
            offset, state = 32, flow["initial"]
            for step, count in enumerate(flow["chunks"]):
                case = dict(id=flow["id"] + f"/{step}", profile=flow["profile"], step=step,
                            offset=offset, length=1056 - offset, nbytes=count, raw_crc=state, c_raw_crc=state)
                wanted = bulk_expected(case); take("stream", case, wanted, True)
                offset, state = offset + count, wanted[0]
                counts.update(hia_stream=1, linux_stream=1)
            whole = dict(id=flow["id"] + "/whole", profile=flow["profile"],
                         offset=32, length=1024, nbytes=1024, raw_crc=flow["initial"])
            require(state == bulk_expected(whole)[0], "Stream model differs from whole input")
            take("stream-whole", whole, (state, state), True)
            counts.update(hia_stream=1, linux_stream=1)
        require(not stream.readline(), "Unexpected native observations")
    return counts


def controls(output, build):
    result = []
    for name, source in catalog.variants(author.render()).items():
        directory = output / "controls" / name; directory.mkdir(parents=True)
        path = directory / "subject.hepta"; path.write_text(source)
        compiled = native.build(directory / "build", path, author.EXPORTS,
                                build["core"]["path"], Path(build["compiler"]["path"]).parent)
        loaded = native.Loaded(compiled); profile = "ccitt" if name.startswith("ccitt") else "itu_t"
        if name.endswith("polynomial"):
            actual = loaded[hname(profile, True)](0, 1)
            wanted = catalog.update(profile, 0, 1)
        else:
            root = C.create_string_buffer(catalog.owner(), len(catalog.owner()))
            actual = loaded[hname(profile)](C.addressof(root) + 32, 1, 1, 0)
            wanted = catalog.checksum(profile, 0, catalog.owner()[32:33])
            require(root.raw == catalog.owner(), "Incorrect extent control altered owner")
        loaded.check(); require(actual != wanted, "Compiled incorrect module escaped: " + name)
        result.append(dict(name=name, actual=actual, expected=wanted,
                           build_report=identity(directory / "build/report.json")))
    return result


def verify_report(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and report["scope"] == SCOPE,
            "Incomplete or overstated native checksum campaign")
    output = Path(report["output"]); author.check()
    require(report["source_inputs"] == source_inputs(), "Native checksum source closure changed")
    for name in report["source_inputs"]:
        require((output / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes(), "Source snapshot changed")
    artifacts = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*"))
                 if path.is_file() and path != output / "report.json"}
    require(artifacts == report["artifacts"], "Complete campaign artifact inventory changed")
    for field in ("native_build_report", "reference_report"):
        require(identity(report[field]["path"]) == report[field], "Prior build report changed")
    built = strict(Path(report["native_build_report"]["path"]).read_bytes())
    native.verify_build(built)
    require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong HIA build")
    c_built = reference.verify(report["reference_report"]["path"])
    parsed = native.elf(Path(c_built["library"]["path"]).read_bytes())
    expected_loaded = {"hia-text": native.elf(Path(built["library"]["path"]).read_bytes())["sections"][".text"]["data"],
                       "c-text": parsed["sections"][".text"]["data"]}
    expected_loaded.update({"c-" + name: raw for name, raw in reference.original_table_bytes().items()})
    for name, raw in expected_loaded.items():
        require((output / (name + ".before.bin")).read_bytes() ==
                (output / (name + ".after.bin")).read_bytes() == raw, "Loaded code/table binding changed")
    counts = replay_observations(output)
    scheduled = list(catalog.protected_cases())
    require(len(report["protected"]) == len(scheduled), "Protected case count differs")
    for row, case in zip(report["protected"], scheduled, strict=True):
        check_protected(row, case)
        if case["protection"] == "fault":
            counts.update(hia_protection_faults=1)
        else:
            counts.update(hia_protected=1, linux_protected=int(row["result"]["linux"] is not None))
    expected_variants = catalog.variants(author.render())
    require([row["name"] for row in report["controls"]] == list(expected_variants), "Incorrect-module inventory differs")
    for row in report["controls"]:
        directory = output / "controls" / row["name"]
        require((directory / "subject.hepta").read_text() == expected_variants[row["name"]], "Wrong variant source")
        require(row["build_report"] == identity(directory / "build/report.json"), "Wrong variant receipt")
        incorrect = strict((directory / "build/report.json").read_bytes()); native.verify_build(incorrect)
        require(incorrect["source"] == identity(directory / "subject.hepta") and incorrect["exports"] == author.EXPORTS,
                "Wrong compiled variant subject")
        profile = "ccitt" if row["name"].startswith("ccitt") else "itu_t"
        wanted = catalog.update(profile, 0, 1) if row["name"].endswith("polynomial") else \
                 catalog.checksum(profile, 0, catalog.owner()[32:33])
        require(row["expected"] == wanted and type(row["actual"]) is int and
                0 <= row["actual"] <= catalog.MASK and row["actual"] != wanted, "Incorrect module was not detected")
        counts.update(hia_control=1)
    require(dict(counts) == report["counts"], "Actual call totals differ")
    return dict(status="PASS", counts=dict(counts),
                actual_hia_returns=sum(value for key, value in counts.items() if key.startswith("hia_") and key != "hia_protection_faults"),
                actual_original_c_calls=sum(value for key, value in counts.items() if key.startswith("linux_")),
                maximum_required_stack=max(row["required_stack_bytes"] for row in built["stack"].values()))


def run(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), scope=SCOPE)
    try:
        author.check(); report["source_inputs"] = source_inputs()
        for name in report["source_inputs"]:
            target = output / "source-inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes()); target.chmod((ROOT / name).stat().st_mode & 0o777)
        build_path = args.native_build_report
        if build_path is None:
            require(args.core_compiler and args.disjoint_compiler_dir, "Pinned compilers required for fresh native build")
            native.build(output / "subject", author.SOURCE, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
            build_path = output / "subject/report.json"
        build = strict(build_path.read_bytes()); native.verify_build(build)
        require(build["source"] == identity(author.SOURCE) and build["exports"] == author.EXPORTS, "Wrong reused HIA source")
        report["native_build_report"] = identity(build_path)
        reference_path = args.reference_report
        if reference_path is None:
            reference.build(output / "original-c"); reference_path = output / "original-c/report.json"
        c_built = reference.verify(reference_path); report["reference_report"] = identity(reference_path)
        loaded = native.Loaded(build); library, check_c = c_library(c_built)
        (output / "hia-text.before.bin").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        for name, raw in check_c().items():
            (output / ("c-" + name + ".before.bin")).write_bytes(raw)
        counts = observations(output, loaded, library)
        report["protected"] = [protected_call(case, loaded, library) for case in catalog.protected_cases()]
        for row in report["protected"]:
            if row["case"]["protection"] == "fault":
                counts.update(hia_protection_faults=1)
            else:
                counts.update(hia_protected=1, linux_protected=int(row["result"]["linux"] is not None))
        loaded.check(); (output / "hia-text.after.bin").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        for name, raw in check_c().items():
            (output / ("c-" + name + ".after.bin")).write_bytes(raw)
        report["controls"] = controls(output, build); counts.update(hia_control=len(report["controls"]))
        report["counts"] = dict(counts)
        require(report["source_inputs"] == source_inputs(), "Inputs changed during qualification")
        report["artifacts"] = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob("*")) if path.is_file()}
        report["status"] = "PASS"; summary = verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-build-report", type=Path)
    parser.add_argument("--reference-report", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    run(parser.parse_args())
