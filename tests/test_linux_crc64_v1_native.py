#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute both HIA CRC64 functions against complete original Linux C."""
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
import author_linux_crc64_v1 as author
import hia_primitives_native as native
import linux_crc64_v1_reference as reference
import linux_crc64_v1_cases as catalog
from hia_python_imports import local_import_closure

SCHEMA = "heptakernel.linux-crc64-native.v1"
SCOPE = dict(guest_calls=0, default_runtime_integrated=False, actual_kernel_caller_integration=False,
             architecture_acceleration_qualified=False, full_linux_acceptance="HOLD")
require, identity, strict = native.require, native.identity, reference.strict


def save(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False); stream.write("\n")


def source_inputs():
    paths = set(reference.source_paths()) | set(native.disjoint.input_paths())
    paths.update((Path(__file__).resolve(), Path(catalog.__file__).resolve(),
        ROOT / "tests/replay_linux_crc64_v1.py", ROOT / "tools/linux_crc64_v1.mk",
        ROOT / "docs/native-linux-crc64-v1.md", native.prelink.LOCK_PATH, native.prelink.SOURCE, native.stack.POLICY))
    paths |= local_import_closure(ROOT, [Path(__file__).resolve(), Path(catalog.__file__).resolve()])
    return {str(p.relative_to(ROOT)): identity(p) for p in sorted(paths)}


def record(stream, phase, case, observed, **extra):
    stream.write(json.dumps(dict(phase=phase, case=case, **observed, **extra), sort_keys=True, separators=(",", ":")) + "\n")


def admitted(case):
    return case["result_length"] == 8 and case["nbytes"] <= case["length"]


def expected(case, raw, result_before):
    if not admitted(case): return catalog.REFUSAL, None, result_before
    value = catalog.checksum(case["kind"], case["seed"], raw[case["offset"]:case["offset"] + case["nbytes"]])
    after = bytearray(result_before); at = case["result_offset"]; after[at:at + 8] = value.to_bytes(8, "little")
    return 0, value, bytes(after)


def invoke(case, loaded, library, input_owner, result_owner, c_seed=None):
    raw, before = input_owner.raw, result_owner.raw
    pointer = C.addressof(input_owner) + case["offset"]; target = C.addressof(result_owner) + case["result_offset"]
    status = loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], target, case["result_length"], case["nbytes"], case["seed"])
    after_hia, result_hia = input_owner.raw, result_owner.raw
    require(after_hia == raw, "HIA changed complete input owner")
    at = case["result_offset"]
    require(result_hia[:at] == before[:at] and result_hia[at + 8:] == before[at + 8:], "HIA changed result guards")
    value = int.from_bytes(result_hia[at:at + 8], "little") if status == 0 else None
    linux = None
    if library is not None and admitted(case):
        linux = getattr(library, "oracle_crc64_" + case["kind"])(case["seed"] if c_seed is None else c_seed, pointer, case["nbytes"])
    after_c, result_c = input_owner.raw, result_owner.raw
    require(after_c == raw and result_c == result_hia, "Original C changed a complete owner")
    return dict(hia_status=status, hia_value=value, linux=linux, input_after_hia=after_hia.hex(), input_after_c=after_c.hex(),
                result_before=before.hex(), result_after_hia=result_hia.hex(), result_after_c=result_c.hex())


def check_observation(case, row, raw, before, c_seed=None):
    status, value, after = expected(case, raw, before)
    require((row["hia_status"], row["hia_value"]) == (status, value), "HIA status/full-width CRC differs")
    linux = None if not admitted(case) else catalog.checksum(case["kind"], case["seed"] if c_seed is None else c_seed,
        raw[case["offset"]:case["offset"] + case["nbytes"]])
    require(row["linux"] == linux, "Original C/table comparison differs")
    require(row["input_after_hia"] == row["input_after_c"] == raw.hex(), "Saved input owner changed")
    require(row["result_before"] == before.hex() and row["result_after_hia"] == row["result_after_c"] == after.hex(), "Result owner/guards differ")


def ordinary_call(case, loaded, library, raw):
    before = catalog.result_owner()
    row = invoke(case, loaded, library, C.create_string_buffer(raw, len(raw)), C.create_string_buffer(before, len(before)))
    check_observation(case, row, raw, before); return row


def protected_bytes():
    return (bytes((i * 37 + 11) & 255 for i in range(8192)), bytes((i * 19 + 0xA3) & 255 for i in range(8192)))


def protected_call(case, loaded, library):
    require(mmap.PAGESIZE == 4096, "Protected cases require 4096-byte pages")
    raw, before = protected_bytes()
    regions = [mmap.mmap(-1, 8192, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE) for _ in range(2)]
    regions[0][:], regions[1][:] = raw, before
    backing = [(C.c_ubyte * 8192).from_buffer(region) for region in regions]
    input_base, result_base = [C.addressof(buffer) for buffer in backing]
    pointer, target = input_base + case["offset"], result_base + case["result_offset"]
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            readonly = case["protection"] == "readonly"
            output_write = admitted(case) and case.get("subject") != "hia-output"
            for address, first_prot in ((input_base, mmap.PROT_READ if readonly else 0),
                (result_base, mmap.PROT_READ | mmap.PROT_WRITE if output_write else 0)):
                require(libc.mprotect(address, 4096, first_prot) == 0 and libc.mprotect(address + 4096, 4096, 0) == 0, "mprotect failed")
            if case["protection"] == "fault":
                if case["subject"] == "c-input": getattr(library, "oracle_crc64_" + case["kind"])(case["seed"], pointer, case["nbytes"])
                else: loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], target, case["result_length"], case["nbytes"], case["seed"])
                raise ValueError("Protection fault witness returned")
            status = loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], target, case["result_length"], case["nbytes"], case["seed"])
            input_hia = C.string_at(input_base, 4096).hex() if readonly else None
            result_hia = C.string_at(result_base, 4096).hex() if output_write else None
            value = int.from_bytes(C.string_at(target, 8), "little") if output_write else None
            linux = getattr(library, "oracle_crc64_" + case["kind"])(case["seed"], pointer, case["nbytes"]) if admitted(case) else None
            payload = dict(hia_status=status, hia_value=value, linux=linux, input_after_hia=input_hia,
                input_after_c=C.string_at(input_base, 4096).hex() if readonly else None, result_after_hia=result_hia,
                result_after_c=C.string_at(result_base, 4096).hex() if output_write else None)
            with os.fdopen(writer, "wb") as stream: stream.write(json.dumps(payload).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(error=repr(error))).encode()); os._exit(1)
    os.close(writer); chunks = []
    while True:
        chunk = os.read(reader, 65536)
        if not chunk: break
        chunks.append(chunk)
    os.close(reader); _, wait_status = os.waitpid(child, 0); payload = b"".join(chunks)
    input_after, result_after = [region[:] for region in regions]
    backing.clear()
    for region in regions: region.close()
    require(input_after == raw, "Protected shared input changed")
    if case["protection"] == "fault":
        require(os.WIFSIGNALED(wait_status) and os.WTERMSIG(wait_status) == signal.SIGSEGV and not payload, "Missing real protection fault")
        require(result_after == before, "Fault witness changed output")
        return dict(signal=signal.SIGSEGV, input_owner=input_after.hex(), result_owner=result_after.hex())
    require(os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status) == 0, "Protected child failed: " + repr(payload))
    observed = dict(signal=0, input_owner=input_after.hex(), result_owner=result_after.hex(), **strict(payload))
    check_protected(case, observed); return observed


def check_protected(case, observed):
    raw, before = protected_bytes()
    require(observed["input_owner"] == raw.hex(), "Protected input differs")
    if case["protection"] == "fault":
        require(observed == dict(signal=signal.SIGSEGV, input_owner=raw.hex(), result_owner=before.hex()), "Saved fault witness differs")
        return
    status, value, after = expected(case, raw, before)
    require((observed["signal"], observed["hia_status"], observed["hia_value"], observed["linux"]) == (0, status, value, value), "Protected CRC/status differs")
    require(observed["result_owner"] == after.hex(), "Protected result/guards differ")
    input_memory = raw[:4096].hex() if case["protection"] == "readonly" else None
    result_memory = after[:4096].hex() if admitted(case) else None
    require(observed["input_after_hia"] == observed["input_after_c"] == input_memory, "Protected per-call input differs")
    require(observed["result_after_hia"] == observed["result_after_c"] == result_memory, "Protected per-call result differs")


def controls(output, built):
    rows = []
    for name, source in catalog.variants(author.render()).items():
        directory = output / "controls" / name; directory.mkdir(parents=True)
        path = directory / "subject.hepta"; path.write_text(source)
        wrong = native.build(directory / "build", path, author.EXPORTS, built["core"]["path"], Path(built["compiler"]["path"]).parent)
        loaded = native.Loaded(wrong); observations = []
        for case in catalog.control_cases(name):
            raw, before = catalog.single_owner(case["byte"]), catalog.result_owner()
            observed = invoke(case, loaded, None, C.create_string_buffer(raw, len(raw)), C.create_string_buffer(before, len(before)))
            status, value, after = expected(case, raw, before)
            require((observed["hia_status"], observed["hia_value"], observed["result_after_hia"]) != (status, value, after.hex()), "Incorrect variant escaped: " + name)
            observations.append(dict(case=case, result=observed))
        loaded.check(); rows.append(dict(name=name, observations=observations, build_report=identity(directory / "build/report.json")))
    return rows


def count_protected(counts, case):
    if case["protection"] == "fault":
        counts.update({("c" if case["subject"] == "c-input" else "hia") + "_protection_faults": 1})
    else: counts.update(hia_protected=1, c_protected=int(admitted(case)))


def summary(counts, built):
    return dict(status="PASS", counts=dict(counts),
        actual_hia_returns=sum(value for key, value in counts.items() if key.startswith("hia_") and key != "hia_protection_faults"),
        actual_original_c_returns=sum(value for key, value in counts.items() if key.startswith("c_") and key != "c_protection_faults"),
        correct_subject_maximum_required_stack=max(row["required_stack_bytes"] for row in built["stack"].values()))


def verify_report(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and report["scope"] == SCOPE, "Incomplete CRC64 report")
    author.check(); output = Path(report["output"])
    require(report["source_inputs"] == source_inputs(), "CRC64 source closure changed")
    for name in report["source_inputs"]:
        require((output / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes(), "Source snapshot changed")
    require(reference.artifacts(output) == report["artifacts"], "Complete campaign artifact inventory changed")
    for key in ("native_build_report", "reference_report"):
        require(identity(report[key]["path"]) == report[key], "Prior build report changed")
    built = strict(Path(report["native_build_report"]["path"]).read_bytes()); native.verify_build(built)
    require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong native subject")
    c_built = reference.verify(report["reference_report"]["path"])
    expected_text = {"hia-text": native.elf(Path(built["library"]["path"]).read_bytes())["sections"][".text"]["data"],
        "c-text": native.elf(Path(c_built["library"]["path"]).read_bytes())["sections"][".text"]["data"],
        **{"c-table-" + kind: reference.table_bytes(kind) for kind in catalog.KINDS}}
    for name, raw in expected_text.items():
        require((output / (name + ".before.bin")).read_bytes() == (output / (name + ".after.bin")).read_bytes() == raw, "Loaded text/table binding differs")
    counts = Counter()
    with gzip.open(output / "observations.jsonl.gz", "rt") as stream:
        def take(phase, case):
            line = stream.readline(); require(bool(line), "Missing saved observation")
            row = strict(line); require(row["phase"] == phase and row["case"] == case, "Saved schedule differs")
            return row
        for case in catalog.byte_cases():
            row = take("byte", case)
            check_observation(case, row, catalog.single_owner(case["byte"]), catalog.result_owner())
            counts.update(hia_byte=1, c_byte=1)
        for case in catalog.bulk_cases():
            row = take("bulk", case); check_observation(case, row, catalog.owner(), catalog.result_owner())
            counts.update(hia_bulk=1, c_bulk=int(admitted(case)))
        for flow in catalog.flows():
            hs = cs = flow["initial"]; offset = 0; before = catalog.result_owner()
            for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                whole = index == len(flow["chunks"]); start = 0 if whole else offset
                h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                case = catalog.case(flow["kind"], h_in, size, size, id=flow["id"] + "/" + str(index)); case["offset"] += start
                row = take("stream", case)
                require((row["hia_in"], row["c_in"]) == (h_in, c_in), "Actual retained state chain differs")
                check_observation(case, row, catalog.owner(), before, c_in)
                before = bytes.fromhex(row["result_after_hia"])
                if whole: require((row["hia_value"], row["linux"]) == (hs, cs), "Retained stream differs from whole buffer")
                else: hs, cs = row["hia_value"], row["linux"]; offset += size
                counts.update(hia_stream=1, c_stream=1)
        require(not stream.read(), "Unexpected saved observations")
    protected = list(catalog.protected_cases())
    require(len(report["protected"]) == len(protected), "Missing protected observations")
    for saved, case in zip(report["protected"], protected):
        require(saved["case"] == case, "Protected schedule differs")
        check_protected(case, saved["result"]); count_protected(counts, case)
    variants = catalog.variants(author.render())
    require([row["name"] for row in report["controls"]] == list(variants), "Incorrect variant inventory differs")
    for row in report["controls"]:
        require(identity(row["build_report"]["path"]) == row["build_report"], "Incorrect build changed")
        wrong = strict(Path(row["build_report"]["path"]).read_bytes()); native.verify_build(wrong)
        require(Path(wrong["source"]["path"]).read_text() == variants[row["name"]] and wrong["exports"] == author.EXPORTS, "Incorrect source/ABI changed")
        cases = list(catalog.control_cases(row["name"]))
        require([entry["case"] for entry in row["observations"]] == cases, "Incorrect variant calls differ")
        for entry, case in zip(row["observations"], cases):
            observed = entry["result"]; raw, before = catalog.single_owner(case["byte"]), catalog.result_owner()
            status, value, after = expected(case, raw, before)
            require((observed["hia_status"], observed["hia_value"], observed["result_after_hia"]) != (status, value, after.hex()), "Incorrect variant not detected")
            require(observed["input_after_hia"] == observed["input_after_c"] == raw.hex() and observed["linux"] is None, "Incorrect control owner/C scope differs")
            actual = bytes.fromhex(observed["result_after_hia"]); at = case["result_offset"]
            require(observed["result_before"] == before.hex() and observed["result_after_c"] == actual.hex(), "Incorrect control output changed")
            require(actual[:at] == before[:at] and actual[at + 8:] == before[at + 8:], "Incorrect control changed result guards")
            counts.update(hia_control=1)
    require(dict(counts) == report["counts"], "Actual native call counts differ")
    return summary(counts, built)


def run(args):
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "Use -I -S -B")
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), scope=SCOPE)
    try:
        author.check(); report["source_inputs"] = source_inputs()
        for name in report["source_inputs"]:
            target = output / "source-inputs" / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes()); target.chmod((ROOT / name).stat().st_mode & 0o777)
        build_path = args.native_build_report
        if build_path is None:
            require(args.core_compiler and args.disjoint_compiler_dir, "Pinned compilers required")
            native.build(output / "subject", author.SOURCE, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
            build_path = output / "subject/report.json"
        reference_path = args.reference_report
        if reference_path is None:
            reference.build(output / "reference"); reference_path = output / "reference/report.json"
        report["native_build_report"], report["reference_report"] = identity(build_path), identity(reference_path)
        built = strict(Path(build_path).read_bytes()); loaded = native.Loaded(built)
        require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong native CRC64 source")
        c_built = reference.verify(reference_path); library, check_c = reference.loaded(c_built)
        (output / "hia-text.before.bin").write_bytes(loaded.text)
        for name, raw in check_c().items(): (output / ("c-" + name + ".before.bin")).write_bytes(raw)
        counts = Counter()
        with gzip.open(output / "observations.jsonl.gz", "wt", encoding="utf-8") as stream:
            for case in catalog.byte_cases():
                row = ordinary_call(case, loaded, library, catalog.single_owner(case["byte"])); record(stream, "byte", case, row)
                counts.update(hia_byte=1, c_byte=1)
            for case in catalog.bulk_cases():
                row = ordinary_call(case, loaded, library, catalog.owner()); record(stream, "bulk", case, row)
                counts.update(hia_bulk=1, c_bulk=int(admitted(case)))
            for flow in catalog.flows():
                hs = cs = flow["initial"]; offset = 0; raw, before = catalog.owner(), catalog.result_owner()
                input_owner = C.create_string_buffer(raw, len(raw)); result_owner = C.create_string_buffer(before, len(before))
                for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                    whole = index == len(flow["chunks"]); start = 0 if whole else offset
                    h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                    case = catalog.case(flow["kind"], h_in, size, size, id=flow["id"] + "/" + str(index)); case["offset"] += start
                    row = invoke(case, loaded, library, input_owner, result_owner, c_in)
                    check_observation(case, row, raw, before, c_in); before = result_owner.raw
                    record(stream, "stream", case, row, hia_in=h_in, c_in=c_in)
                    actual_state = int.from_bytes(before[case["result_offset"]:case["result_offset"] + 8], "little")
                    require(actual_state == row["hia_value"], "Retained native output differs")
                    if whole: require((actual_state, row["linux"]) == (hs, cs), "Whole buffer differs from actual retained state")
                    else: hs, cs = actual_state, row["linux"]; offset += size
                    counts.update(hia_stream=1, c_stream=1)
        report["protected"] = []
        for case in catalog.protected_cases():
            report["protected"].append(dict(case=case, result=protected_call(case, loaded, library)))
            count_protected(counts, case)
        loaded.check(); (output / "hia-text.after.bin").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        for name, raw in check_c().items(): (output / ("c-" + name + ".after.bin")).write_bytes(raw)
        report["controls"] = controls(output, built)
        counts.update(hia_control=sum(len(row["observations"]) for row in report["controls"]))
        report["counts"] = dict(counts)
        require(report["source_inputs"] == source_inputs(), "Inputs changed during campaign")
        report["artifacts"] = reference.artifacts(output); report["status"] = "PASS"
        result = verify_report(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-build-report", type=Path)
    parser.add_argument("--reference-report", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    run(parser.parse_args())
