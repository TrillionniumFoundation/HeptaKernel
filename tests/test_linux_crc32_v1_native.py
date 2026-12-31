#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute three native HIA CRC32 exports against complete original Linux C."""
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
import author_linux_crc32_v1 as author
import hia_primitives_native as native
import linux_crc32_v1_reference as reference
import linux_crc32_v1_cases as catalog
from hia_python_imports import local_import_closure

SCHEMA = "heptakernel.linux-crc32-native.v1"
SCOPE = dict(guest_calls=0, default_runtime_integrated=False, actual_kernel_caller_integration=False,
             architecture_acceleration_qualified=False, header_ethernet_macros_qualified=False, full_linux_acceptance="HOLD")
require, identity, strict = native.require, native.identity, reference.strict


def save(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False); stream.write("\n")


def source_inputs():
    paths = set(reference.source_paths()) | set(native.disjoint.input_paths())
    paths.update((Path(__file__).resolve(), Path(catalog.__file__).resolve(),
        ROOT / "tests/replay_linux_crc32_v1.py", ROOT / "tools/linux_crc32_v1.mk",
        ROOT / "docs/native-linux-crc32-v1.md", native.prelink.LOCK_PATH, native.prelink.SOURCE, native.stack.POLICY))
    paths |= local_import_closure(ROOT, [Path(__file__).resolve(), Path(catalog.__file__).resolve()])
    return {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}


def record(stream, phase, case, observed, **extra):
    stream.write(json.dumps(dict(phase=phase, case=case, **observed, **extra), sort_keys=True, separators=(",", ":")) + "\n")


def admitted(case):
    return case["nbytes"] <= case["length"]


def expected(case, raw, c_seed=None):
    if not admitted(case): return catalog.REFUSAL, None
    data = raw[case["offset"]:case["offset"] + case["nbytes"]]
    return (catalog.checksum(case["kind"], case["raw_seed"], data),
            catalog.checksum(case["kind"], case["raw_seed"] if c_seed is None else c_seed, data))


def invoke(case, loaded, library, owner, c_seed=None):
    raw = owner.raw; pointer = C.addressof(owner) + case["offset"]
    hia = loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], case["nbytes"], case["raw_seed"])
    after_hia = owner.raw; require(after_hia == raw, "HIA changed complete owner")
    linux = None
    if library is not None and admitted(case):
        linux = getattr(library, "oracle_" + case["kind"])(case["raw_seed"] if c_seed is None else c_seed, pointer, case["nbytes"])
    after_c = owner.raw; require(after_c == raw, "Original C changed complete owner")
    return dict(hia=hia, linux=linux, owner_after_hia=after_hia.hex(), owner_after_c=after_c.hex())


def check_observation(case, row, raw, c_seed=None):
    require((row["hia"], row["linux"]) == expected(case, raw, c_seed), "CRC32 native/table result differs")
    require(row["owner_after_hia"] == row["owner_after_c"] == raw.hex(), "Complete owner differs")


def ordinary_call(case, loaded, library, raw):
    row = invoke(case, loaded, library, C.create_string_buffer(raw, len(raw)))
    check_observation(case, row, raw); return row


def protected_bytes():
    return bytes((i * 37 + 11) & 255 for i in range(8192))


def protected_call(case, loaded, library):
    require(mmap.PAGESIZE == 4096, "Protected cases require 4096-byte pages")
    raw = protected_bytes()
    region = mmap.mmap(-1, 8192, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE); region[:] = raw
    backing = (C.c_ubyte * 8192).from_buffer(region); base = C.addressof(backing); pointer = base + case["offset"]
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            readonly = case["protection"] == "readonly"
            require(libc.mprotect(base, 4096, mmap.PROT_READ if readonly else 0) == 0 and
                    libc.mprotect(base + 4096, 4096, 0) == 0, "mprotect failed")
            if case["protection"] == "fault":
                if case["subject"] == "c": getattr(library, "oracle_" + case["kind"])(case["raw_seed"], pointer, case["nbytes"])
                else: loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], case["nbytes"], case["raw_seed"])
                raise ValueError("Protection fault witness returned")
            hia = loaded[author.OPERATIONS[case["kind"]]](pointer, case["length"], case["nbytes"], case["raw_seed"])
            after_hia = C.string_at(base, 4096).hex() if readonly else None
            linux = getattr(library, "oracle_" + case["kind"])(case["raw_seed"], pointer, case["nbytes"]) if admitted(case) else None
            payload = dict(hia=hia, linux=linux, owner_after_hia=after_hia,
                           owner_after_c=C.string_at(base, 4096).hex() if readonly else None)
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
    after = region[:]; del backing; region.close()
    require(after == raw, "Protected shared owner changed")
    if case["protection"] == "fault":
        require(os.WIFSIGNALED(wait_status) and os.WTERMSIG(wait_status) == signal.SIGSEGV and not payload, "Missing real protection fault")
        return dict(signal=signal.SIGSEGV, owner=after.hex())
    require(os.WIFEXITED(wait_status) and os.WEXITSTATUS(wait_status) == 0, "Protected child failed: " + repr(payload))
    observed = dict(signal=0, owner=after.hex(), **strict(payload)); check_protected(case, observed); return observed


def check_protected(case, observed):
    raw = protected_bytes(); require(observed["owner"] == raw.hex(), "Protected owner differs")
    if case["protection"] == "fault":
        require(observed == dict(signal=signal.SIGSEGV, owner=raw.hex()), "Saved fault witness differs"); return
    require(observed["signal"] == 0 and (observed["hia"], observed["linux"]) == expected(case, raw), "Protected result differs")
    memory = raw[:4096].hex() if case["protection"] == "readonly" else None
    require(observed["owner_after_hia"] == observed["owner_after_c"] == memory, "Protected per-call owner differs")


def controls(output, built):
    rows = []
    for name, source in catalog.variants(author.render()).items():
        directory = output / "controls" / name; directory.mkdir(parents=True)
        path = directory / "subject.hepta"; path.write_text(source)
        wrong = native.build(directory / "build", path, author.EXPORTS, built["core"]["path"], Path(built["compiler"]["path"]).parent)
        loaded = native.Loaded(wrong); observations = []
        for case in catalog.control_cases(name):
            raw = catalog.single_owner(case["byte"])
            row = invoke(case, loaded, None, C.create_string_buffer(raw, len(raw)))
            wanted, _ = expected(case, raw)
            require(row["hia"] != wanted, "Incorrect variant escaped: " + name)
            observations.append(dict(case=case, result=row))
        loaded.check(); rows.append(dict(name=name, observations=observations, build_report=identity(directory / "build/report.json")))
    return rows


def count_protected(counts, case):
    if case["protection"] == "fault": counts.update({case["subject"] + "_protection_faults": 1})
    else: counts.update(hia_protected=1, c_protected=int(admitted(case)))


def summary(counts, built):
    return dict(status="PASS", counts=dict(counts),
        actual_hia_returns=sum(value for key, value in counts.items() if key.startswith("hia_") and key != "hia_protection_faults"),
        actual_original_c_returns=sum(value for key, value in counts.items() if key.startswith("c_") and key != "c_protection_faults"),
        correct_subject_maximum_required_stack=max(row["required_stack_bytes"] for row in built["stack"].values()))


def verify_report(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and report["scope"] == SCOPE, "Incomplete CRC32 report")
    author.check(); output = Path(report["output"])
    require(report["source_inputs"] == source_inputs(), "CRC32 source closure changed")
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
            row = take("byte", case); check_observation(case, row, catalog.single_owner(case["byte"]))
            counts.update(hia_byte=1, c_byte=1)
        for case in catalog.bulk_cases():
            row = take("bulk", case); check_observation(case, row, catalog.owner())
            counts.update(hia_bulk=1, c_bulk=int(admitted(case)))
        for flow in catalog.flows():
            hs = cs = flow["initial"]; offset = 0
            for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                whole = index == len(flow["chunks"]); start = 0 if whole else offset
                h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                case = catalog.case(flow["kind"], h_in, size, size, id=flow["id"] + "/" + str(index)); case["offset"] += start
                row = take("stream", case)
                require((row["hia_in"], row["c_in"]) == (h_in, c_in), "Actual retained state chain differs")
                check_observation(case, row, catalog.owner(), c_in)
                if whole: require((row["hia"], row["linux"]) == (hs, cs), "Retained stream differs from whole buffer")
                else: hs, cs = row["hia"], row["linux"]; offset += size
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
            observed = entry["result"]; raw = catalog.single_owner(case["byte"]); wanted, _ = expected(case, raw)
            require(observed["hia"] != wanted and observed["linux"] is None, "Incorrect variant not detected")
            require(observed["owner_after_hia"] == observed["owner_after_c"] == raw.hex(), "Incorrect control owner differs")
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
        require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong native CRC32 source")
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
                hs = cs = flow["initial"]; offset = 0; raw = catalog.owner(); owner = C.create_string_buffer(raw, len(raw))
                for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                    whole = index == len(flow["chunks"]); start = 0 if whole else offset
                    h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                    case = catalog.case(flow["kind"], h_in, size, size, id=flow["id"] + "/" + str(index)); case["offset"] += start
                    row = invoke(case, loaded, library, owner, c_in); check_observation(case, row, raw, c_in)
                    record(stream, "stream", case, row, hia_in=h_in, c_in=c_in)
                    if whole: require((row["hia"], row["linux"]) == (hs, cs), "Whole buffer differs from actual retained state")
                    else: hs, cs = row["hia"], row["linux"]; offset += size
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
