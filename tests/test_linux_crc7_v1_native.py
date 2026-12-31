#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the native CRC7 exports against original Linux C and full owners."""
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
import author_linux_crc7_v1 as author
import hia_primitives_native as native
import linux_crc7_v1_reference as reference
import linux_crc7_v1_cases as catalog
from hia_python_imports import local_import_closure

SCHEMA = "heptakernel.linux-crc7-native.v1"
SCOPE = dict(guest_calls=0, default_runtime_integrated=False,
             actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")
require, identity, strict = native.require, native.identity, reference.strict


def save(path, value):
    with Path(path).open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False); stream.write("\n")


def source_inputs():
    paths = set(reference.source_paths()) | set(native.disjoint.input_paths())
    paths.update((Path(__file__).resolve(), Path(catalog.__file__).resolve(),
                  ROOT / "tests/replay_linux_crc7_v1.py", ROOT / "tools/linux_crc7_v1.mk",
                  ROOT / "docs/native-linux-crc7-v1.md", native.prelink.LOCK_PATH,
                  native.prelink.SOURCE, native.stack.POLICY))
    paths |= local_import_closure(ROOT, [Path(__file__).resolve(), Path(catalog.__file__).resolve()])
    return {str(p.relative_to(ROOT)): identity(p) for p in sorted(paths)}


def record(stream, phase, case, **observed):
    row = dict(phase=phase, case=case, **observed)
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return row


def bulk_expected(case, raw):
    if case["nbytes"] > case["length"]: return catalog.REFUSAL, None
    start = case.get("offset", 0)
    value = catalog.checksum(case["raw_crc"], raw[start:start + case["nbytes"]])
    return value, value


def bulk_call(case, loaded, library, raw):
    owner = C.create_string_buffer(raw, len(raw)); pointer = C.addressof(owner) + case.get("offset", 0)
    hia = loaded[author.BULK](pointer, case["length"], case["nbytes"], case["raw_crc"])
    after_hia = owner.raw; require(after_hia == raw, "HIA changed complete owner")
    linux = None
    if case["nbytes"] <= case["length"]:
        linux = library.oracle_crc7_be(case["raw_crc"], pointer, case["nbytes"])
    after_c = owner.raw; require(after_c == raw, "C changed complete owner")
    require((hia, linux) == bulk_expected(case, raw), "Bulk result differs from original table")
    return dict(hia=hia, linux=linux, owner_after_hia=after_hia.hex(), owner_after_c=after_c.hex())


def protected_call(case, loaded, library):
    require(mmap.PAGESIZE == 4096, "Protected cases require 4096-byte pages")
    raw = bytes((i * 37 + 11) & 255 for i in range(4096))
    region = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE); region[:] = raw
    backing = (C.c_ubyte * 4096).from_buffer(region); pointer = C.addressof(backing)
    reader, writer = os.pipe(); child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            readonly = case["protection"] == "readonly"
            require(libc.mprotect(pointer, 4096, mmap.PROT_READ if readonly else 0) == 0, "mprotect failed")
            if case["protection"] == "fault":
                if case["subject"] == "hia": loaded[author.BULK](pointer, 1, 1, case["raw_crc"])
                else: library.oracle_crc7_be(case["raw_crc"], pointer, 1)
                raise ValueError("Protection fault witness returned")
            hia = loaded[author.BULK](pointer, case["length"], case["nbytes"], case["raw_crc"])
            after_hia = C.string_at(pointer, 4096).hex() if readonly else None
            linux = library.oracle_crc7_be(case["raw_crc"], pointer, case["nbytes"]) if case["nbytes"] <= case["length"] else None
            after_c = C.string_at(pointer, 4096).hex() if readonly else None
            payload = dict(hia=hia, linux=linux, owner_after_hia=after_hia, owner_after_c=after_c)
            with os.fdopen(writer, "wb") as stream: stream.write(json.dumps(payload).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(error=repr(error))).encode()); os._exit(1)
    os.close(writer); chunks = []
    while True:
        chunk = os.read(reader, 65536)
        if not chunk: break
        chunks.append(chunk)
    os.close(reader); _, status = os.waitpid(child, 0); payload = b"".join(chunks)
    observed = region[:]; del backing; region.close()
    require(observed == raw, "Protected shared owner changed")
    if case["protection"] == "fault":
        require(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV and not payload, "Missing real protection fault")
        return dict(signal=signal.SIGSEGV, owner=observed.hex())
    require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, "Protected child failed: " + repr(payload))
    result = strict(payload); require((result["hia"], result["linux"]) == bulk_expected(case, raw), "Protected result differs")
    expected_owner = raw.hex() if case["protection"] == "readonly" else None
    require(result["owner_after_hia"] == result["owner_after_c"] == expected_owner, "Protected per-call owner differs")
    return dict(signal=0, owner=observed.hex(), **result)


def control_expected(name):
    return 1 if name == "cleared-initial-low-bit" else catalog.update(0, 1)


def controls(output, built):
    rows = []
    for name, source in catalog.variants(author.render()).items():
        directory = output / "controls" / name; directory.mkdir(parents=True)
        path = directory / "subject.hepta"; path.write_text(source)
        wrong = native.build(directory / "build", path, author.EXPORTS,
                             built["core"]["path"], Path(built["compiler"]["path"]).parent)
        loaded = native.Loaded(wrong)
        if name in ("wrong-polynomial", "right-aligned-result"):
            actual = loaded[author.BYTE](0, 1)
        else:
            raw = catalog.single_owner(1); owner = C.create_string_buffer(raw, len(raw))
            empty = name == "cleared-initial-low-bit"
            actual = loaded[author.BULK](C.addressof(owner) + 15, 0 if empty else 1,
                                        0 if empty else 1, 1 if empty else 0)
            require(owner.raw == raw, "Incorrect control changed owner")
        loaded.check(); wanted = control_expected(name)
        require(actual != wanted, "Compiled incorrect variant escaped: " + name)
        rows.append(dict(name=name, actual=actual, expected=wanted, build_report=identity(directory / "build/report.json")))
    return rows


def verify_report(report):
    require(report["schema"] == SCHEMA and report["status"] == "PASS" and report["scope"] == SCOPE, "Incomplete CRC7 report")
    author.check(); output = Path(report["output"])
    require(report["source_inputs"] == source_inputs(), "CRC7 source closure changed")
    for name in report["source_inputs"]:
        require((output / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes(), "Source snapshot changed")
    require(reference.artifacts(output) == report["artifacts"], "Complete campaign artifact inventory changed")
    for key in ("native_build_report", "reference_report"):
        require(identity(report[key]["path"]) == report[key], "Prior build report changed")
    built = strict(Path(report["native_build_report"]["path"]).read_bytes()); native.verify_build(built)
    require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong native subject")
    c_built = reference.verify(report["reference_report"]["path"])
    c_elf = native.elf(Path(c_built["library"]["path"]).read_bytes())
    expected_bytes = {"hia-text": native.elf(Path(built["library"]["path"]).read_bytes())["sections"][".text"]["data"],
                      "c-text": c_elf["sections"][".text"]["data"], "c-table": bytes(catalog.table())}
    for name, raw in expected_bytes.items():
        require((output / (name + ".before.bin")).read_bytes() == (output / (name + ".after.bin")).read_bytes() == raw,
                "Loaded text/table binding changed")
    counts = Counter()
    with gzip.open(output / "observations.jsonl.gz", "rt") as stream:
        def take(phase, case):
            line = stream.readline(); require(bool(line), "Missing saved observation")
            row = strict(line); require(row["phase"] == phase and row["case"] == case, "Saved schedule differs")
            return row
        for case in catalog.byte_cases():
            row = take("byte", case); expected = catalog.update(case["raw_crc"], case["raw_byte"])
            require(all(row[name] == expected for name in ("hia_byte", "linux_byte", "hia", "linux")), "Saved byte result differs")
            raw = catalog.single_owner(case["raw_byte"]).hex()
            require(row["owner_after_hia"] == row["owner_after_c"] == raw, "Saved byte owner differs")
            counts.update(hia_byte=1, linux_byte=1, hia_one_byte_buffer=1, linux_one_byte_buffer=1)
        for case in catalog.bulk_cases():
            row = take("bulk", case)
            require((row["hia"], row["linux"]) == bulk_expected(case, catalog.owner()), "Saved bulk result differs")
            require(row["owner_after_hia"] == row["owner_after_c"] == catalog.owner().hex(), "Saved bulk owner differs")
            counts.update(hia_bulk=1, linux_bulk=int(row["linux"] is not None))
        for flow in catalog.flows():
            hs = cs = flow["initial"]; offset = 0
            for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                whole = index == len(flow["chunks"]); start = 0 if whole else offset
                case = dict(flow=flow["id"], step=index, offset=32 + start, length=size, nbytes=size)
                row = take("stream", case)
                h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                require((row["hia_in"], row["linux_in"]) == (h_in, c_in), "Actual retained state chain differs")
                raw = catalog.owner()[32 + start:32 + start + size]
                require(row["hia"] == catalog.checksum(h_in, raw) and row["linux"] == catalog.checksum(c_in, raw), "Saved stream result differs")
                require(row["owner_after_hia"] == row["owner_after_c"] == catalog.owner().hex(), "Stream owner differs")
                if whole: require((row["hia"], row["linux"]) == (hs, cs), "Retained stream differs from whole buffer")
                else: hs, cs = row["hia"], row["linux"]; offset += size
                counts.update(hia_stream=1, linux_stream=1)
        require(not stream.read(), "Unexpected saved observations")
    protected = list(catalog.protected_cases())
    require(len(report["protected"]) == len(protected), "Missing protected observations")
    sentinel = bytes((i * 37 + 11) & 255 for i in range(4096))
    for saved, case in zip(report["protected"], protected):
        require(saved["case"] == case, "Protected schedule differs"); result = saved["result"]
        require(result["owner"] == sentinel.hex(), "Protected owner differs")
        if case["protection"] == "fault":
            require(result == dict(signal=signal.SIGSEGV, owner=sentinel.hex()), "Missing protection fault")
            counts.update({case["subject"] + "_protection_faults": 1})
        else:
            require(result["signal"] == 0 and (result["hia"], result["linux"]) == bulk_expected(case, sentinel), "Protected return differs")
            memory = sentinel.hex() if case["protection"] == "readonly" else None
            require(result["owner_after_hia"] == result["owner_after_c"] == memory, "Protected per-call owner differs")
            counts.update(hia_protected=1, linux_protected=int(result["linux"] is not None))
    variants = catalog.variants(author.render())
    require([r["name"] for r in report["controls"]] == list(variants), "Incorrect variant inventory differs")
    for row in report["controls"]:
        require(identity(row["build_report"]["path"]) == row["build_report"], "Incorrect build changed")
        wrong = strict(Path(row["build_report"]["path"]).read_bytes()); native.verify_build(wrong)
        require(Path(wrong["source"]["path"]).read_text() == variants[row["name"]], "Incorrect source changed")
        require(row["expected"] == control_expected(row["name"]) and row["actual"] != row["expected"], "Incorrect variant not detected")
        counts.update(hia_control=1)
    require(dict(counts) == report["counts"], "Actual call counts differ")
    return dict(status="PASS", counts=dict(counts),
                actual_hia_returns=sum(v for k, v in counts.items() if k.startswith("hia_") and k != "hia_protection_faults"),
                actual_original_c_returns=sum(v for k, v in counts.items() if k.startswith("linux_")),
                correct_subject_maximum_required_stack=max(r["required_stack_bytes"] for r in built["stack"].values()))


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
            require(args.core_compiler and args.disjoint_compiler_dir, "Pinned compilers required")
            native.build(output / "subject", author.SOURCE, author.EXPORTS, args.core_compiler, args.disjoint_compiler_dir)
            build_path = output / "subject/report.json"
        reference_path = args.reference_report
        if reference_path is None:
            reference.build(output / "reference"); reference_path = output / "reference/report.json"
        report["native_build_report"], report["reference_report"] = identity(build_path), identity(reference_path)
        built = strict(Path(build_path).read_bytes()); loaded = native.Loaded(built)
        require(built["source"] == identity(author.SOURCE) and built["exports"] == author.EXPORTS, "Wrong native CRC7 source")
        c_built = reference.verify(reference_path); library, check_c = reference.loaded(c_built)
        (output / "hia-text.before.bin").write_bytes(loaded.text)
        for name, raw in check_c().items(): (output / ("c-" + name + ".before.bin")).write_bytes(raw)
        counts = Counter()
        with gzip.open(output / "observations.jsonl.gz", "wt", encoding="utf-8") as stream:
            for case in catalog.byte_cases():
                hbyte = loaded[author.BYTE](case["raw_crc"], case["raw_byte"])
                cbyte = library.oracle_crc7_byte(case["raw_crc"], case["raw_byte"])
                require(hbyte == cbyte == catalog.update(case["raw_crc"], case["raw_byte"]), "Full byte-domain result differs")
                bulk = dict(offset=15, length=1, nbytes=1, raw_crc=case["raw_crc"])
                observed = bulk_call(bulk, loaded, library, catalog.single_owner(case["raw_byte"]))
                record(stream, "byte", case, hia_byte=hbyte, linux_byte=cbyte, **observed)
                counts.update(hia_byte=1, linux_byte=1, hia_one_byte_buffer=1, linux_one_byte_buffer=1)
            for case in catalog.bulk_cases():
                observed = bulk_call(case, loaded, library, catalog.owner())
                record(stream, "bulk", case, **observed)
                counts.update(hia_bulk=1, linux_bulk=int(observed["linux"] is not None))
            for flow in catalog.flows():
                hs = cs = flow["initial"]; offset = 0; raw = catalog.owner()
                owner = C.create_string_buffer(raw, len(raw))
                for index, size in enumerate([*flow["chunks"], sum(flow["chunks"])]):
                    whole = index == len(flow["chunks"]); start = 0 if whole else offset
                    h_in, c_in = (flow["initial"], flow["initial"]) if whole else (hs, cs)
                    pointer = C.addressof(owner) + 32 + start
                    hia = loaded[author.BULK](pointer, size, size, h_in)
                    after_hia = owner.raw; require(after_hia == raw, "Retained HIA call changed owner")
                    linux = library.oracle_crc7_be(c_in, pointer, size)
                    after_c = owner.raw; require(after_c == raw, "Retained C call changed owner")
                    expected = catalog.checksum(h_in, raw[32 + start:32 + start + size])
                    require(hia == linux == expected, "Retained native stream differs")
                    case = dict(flow=flow["id"], step=index, offset=32 + start, length=size, nbytes=size)
                    record(stream, "stream", case, hia_in=h_in, linux_in=c_in, hia=hia, linux=linux,
                           owner_after_hia=after_hia.hex(), owner_after_c=after_c.hex())
                    if whole: require((hia, linux) == (hs, cs), "Whole buffer differs from actual retained state")
                    else: hs, cs = hia, linux; offset += size
                    counts.update(hia_stream=1, linux_stream=1)
        report["protected"] = []
        for case in catalog.protected_cases():
            result = protected_call(case, loaded, library)
            report["protected"].append(dict(case=case, result=result))
            if case["protection"] == "fault": counts.update({case["subject"] + "_protection_faults": 1})
            else: counts.update(hia_protected=1, linux_protected=int(result["linux"] is not None))
        loaded.check(); (output / "hia-text.after.bin").write_bytes(C.string_at(loaded.address, len(loaded.text)))
        for name, raw in check_c().items(): (output / ("c-" + name + ".after.bin")).write_bytes(raw)
        report["controls"] = controls(output, built); counts.update(hia_control=len(report["controls"]))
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
