#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the Linux zero-area donor and the inherited contiguous-PMM caller."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hia_primitives_native as native
import pmm_contiguous_linux_bitmap_v2_native_support as pmm_native
import linux_bitmap_zero_area_v1_cases as model
import test_pmm_contiguous as legacy
import pmm_contiguous_catalog_replay as pmm_saved
import author_linux_bitmap_zero_area_v1 as author

SOURCES = {"donor": ROOT / "src/linux_bitmap_zero_area_v1.hepta",
           "pmm": ROOT / "src/pmm_contiguous_linux_bitmap_v2.hepta"}
SPECS = {"donor": {name: {"parameters": [6,6,7], "effects": 14} for name in model.EXPORTS.values()},
         "pmm": {"pmm_contiguous": {"parameters": [6,7,7], "effects": 14}}}
HELPERS = {"donor": native, "pmm": pmm_native}
SCHEMA = "heptakernel.linux-bitmap-zero-area-pmm-v1-native.v1"

def compressed(path):
    return gzip.open(path, "wt", encoding="utf-8")

def invoke(loaded, name, expected):
    before = [bytes.fromhex(x) for x in expected["before"]]
    allocations = [C.create_string_buffer(x, len(x)) for x in before]
    args = []
    for memory, length in zip(allocations, expected["lengths"]):
        address = C.addressof(memory) + 32 + expected["alignment"]
        assert address % 8 == expected["alignment"]
        args += [address, length]
    actual_before = [x.raw.hex() for x in allocations]
    code = loaded[name](*args)
    return {**expected, "before": actual_before, "result": code,
            "after": [x.raw.hex() for x in allocations]}

def execute_donor(output, loaded):
    counters = Counter()
    path = output / "observations.jsonl.gz"
    with compressed(path) as trace:
        for index, item in enumerate(model.cases()):
            expected = model.expected_record(index, item)
            actual = invoke(loaded, model.EXPORTS[item["width"]], expected)
            trace.write(json.dumps(actual, sort_keys=True) + "\n")
            assert actual == expected, (index, item["group"], item["width"])
            counters[item["group"]] += 1
    loaded.check()
    return dict(status="PASS", native_calls=sum(counters.values()), groups=dict(counters),
                complete_allocation_comparisons=sum(counters.values()), log=native.identity(path))

class PmmCampaign(legacy.Native):
    def __init__(self, loaded, trace):
        self.library = loaded.library
        self.function = loaded["pmm_contiguous"]
        self.trace = trace
        self.calls = 0
        self.statuses = {str(i): 0 for i in range(8)}
        self.checked_bytes = 0
        self.checked_guard_bytes = 0

def execute_pmm(output, loaded):
    path = output / "observations.jsonl.gz"
    with compressed(path) as trace:
        subject = PmmCampaign(loaded, trace)
        legacy.campaign(subject)
    assert all(subject.statuses[str(i)] > 0 for i in range(8))
    loaded.check()
    return dict(status="PASS", native_calls=subject.calls, statuses=subject.statuses,
                whole_root_bytes=subject.checked_bytes, guard_bytes=subject.checked_guard_bytes)

def pmm_alignment_cases():
    ordinary = legacy.state_for([True, True] + [False] * 15, 2)
    occupied = legacy.state_for([True] * 17, 2)
    corrupt = bytearray(ordinary)
    corrupt[-5] |= 0x80
    inputs = (
        (legacy.request(0, 3, 4), ordinary),
        (legacy.request(0, 17, 1), legacy.state_for([False] * 17)),
        (legacy.request(0, 1, 1 << 40), ordinary),
        (legacy.request(1, 0x603000, 3), occupied),
        (legacy.request(1, 0x601000, 1), occupied),
        (legacy.request(0, 3, 4), bytes(corrupt)),
    )
    index = 0
    for alignment in range(8):
        for req, state in inputs:
            reply = b"\xa5" * 24
            code, after_reply, after_state = legacy.oracle(req, reply, state)
            before, after = [], []
            for n, (old, new) in enumerate(zip((req, reply, state), (req, after_reply, after_state))):
                prefix = bytes([0x91 + n]) * (32 + alignment)
                suffix = bytes([0xe1 + n]) * 32
                before.append((prefix + old + suffix).hex())
                after.append((prefix + new + suffix).hex())
            yield dict(index=index, group="pmm-byte-alignment", alignment=alignment,
                       lengths=[len(req),len(reply),len(state)], result=code, before=before, after=after)
            index += 1

def execute_alignment(output, loaded):
    path = output / "alignment.jsonl.gz"
    calls = 0
    with compressed(path) as trace:
        for expected in pmm_alignment_cases():
            actual = invoke(loaded, "pmm_contiguous", expected)
            trace.write(json.dumps(actual, sort_keys=True) + "\n")
            assert actual == expected
            calls += 1
    loaded.check()
    return dict(status="PASS", native_calls=calls, host_alignments=list(range(8)))

def worker(output):
    document = json.loads((output / "worker-input.json").read_bytes())
    loaded = {kind: HELPERS[kind].Loaded(document[kind]) for kind in ("donor", "pmm")}
    donor = execute_donor(output / "donor-observations", loaded["donor"])
    pmm = execute_pmm(output / "pmm-observations", loaded["pmm"])
    alignment = execute_alignment(output / "pmm-observations", loaded["pmm"])
    print(json.dumps(dict(status="PASS", donor=donor, pmm=pmm, alignment=alignment), sort_keys=True))

def protected_worker(output):
    document = json.loads((output / "worker-input.json").read_bytes())
    donor, pmm = native.Loaded(document["donor"]), pmm_native.Loaded(document["pmm"])
    system = C.CDLL(None)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    system.mprotect.restype = C.c_int
    page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    pointer = C.addressof(C.c_ubyte.from_buffer(page))
    assert system.mprotect(pointer, mmap.PAGESIZE, 0) == 0
    calls = 0
    def input_buffer(raw):
        return C.create_string_buffer(raw, len(raw))
    for width, name in model.EXPORTS.items():
        fn = donor[name]
        for length in (0, 1, 7, 9, model.U64):
            assert fn(pointer, 1, pointer, 40, pointer, length) == model.INVALID
            calls += 1
        out = input_buffer(b"\xa5" * 8)
        for length in (0, 1, 39, 41, model.U64):
            assert fn(pointer, 1, pointer, length, C.addressof(out), 8) == model.INVALID
            assert out.raw == b"\xa5" * 8
            calls += 1
        assert fn(pointer, 8193, pointer, 40, C.addressof(out), 8) == model.INVALID
        calls += 1
        for values in ((17,0,1,0,0), (17,0,1,2,0), (17,0,1,3,(1 << width) - 1)):
            req = input_buffer(model.request(*values))
            length = 2 if values[3] == 0 else 3
            assert fn(pointer, length, C.addressof(req), 40, C.addressof(out), 8) == model.INVALID
            assert out.raw == b"\xa5" * 8
            calls += 1
        req = input_buffer(model.request(65536,65536,model.U64,model.U64,model.U64))
        assert fn(pointer, 0, C.addressof(req), 40, C.addressof(out), 8) == 0
        assert out.raw == struct.pack("<Q",65536)
        calls += 1
    fn = pmm["pmm_contiguous"]
    for length in (0, 1, 23, 25, model.U64):
        assert fn(pointer, 32, pointer, length, pointer, 64) == 1
        calls += 1
    out = input_buffer(b"\xa5" * 24)
    for length in (0, 31, 33, model.U64):
        assert fn(pointer, length, C.addressof(out), 24, pointer, 64) == 2
        assert out.raw == struct.pack("<3Q",2,model.U64,0)
        calls += 1
    for req_bytes, code, state_len in ((legacy.request(2,0,0),3,64),
                                       (legacy.request(0,1,1,1),4,64),
                                       (legacy.request(0,1,1),5,63)):
        req = input_buffer(req_bytes)
        assert fn(C.addressof(req),32,C.addressof(out),24,pointer,state_len) == code
        assert out.raw == struct.pack("<3Q",code,model.U64,0)
        calls += 1
    assert system.mprotect(pointer, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0
    page.close()
    donor.check(); pmm.check()
    print(json.dumps(dict(status="PASS", calls=calls, donor_calls=30, pmm_calls=12,
                          protected_no_read_admission=True), sort_keys=True))

def control_sources(kind):
    source = SOURCES[kind].read_text()
    if kind == "donor":
        changes = (
            ("skips-interval-validation", [("compare.gt(za_back_cursor,za_back_first)",
                                           "compare.lt(za_back_cursor,za_back_first)")]),
            ("rounds-down", [("bit.and(za_align_biased,za_align_inverse)",
                             "bit.and(za_align_absolute,za_align_inverse)")]),
            ("wrong-no-area-result", [("publish(za_align_output,za_align_size)",
                                      "publish(za_align_output,za_align_end)")]),
            ("partial-result-publication", [('lp_eight:u64 = const() {"value":8}\n  lp_more:bool = compare.lt(lp_index,lp_eight)\n  branch lp_more byte(lp_output',
                                            'lp_eight:u64 = const() {"value":7}\n  lp_more:bool = compare.lt(lp_index,lp_eight)\n  branch lp_more byte(lp_output')]),
        )
        expected_counts = (2, 2, 2, 1)
    else:
        changes = (
            ("relative-pfn-alignment", [
                ("int.add.wrap(za_align_absolute,za_align_mask)", "int.add.wrap(za_align_pos,za_align_mask)"),
                ("int.sub.wrap(za_align_rounded,za_align_pfn)", "bit.or(za_align_rounded,za_align_rounded)")]),
            ("skips-interval-validation", [("compare.gt(za_back_cursor,za_back_first)",
                                           "compare.lt(za_back_cursor,za_back_first)")]),
            ("reserved-release-admitted", [("compare.ge(ustart,u_prefix)",
                                           "compare.ge(u_pages,u_prefix)")]),
        )
        expected_counts = (1, 1, 1)
    for (name, pairs), count in zip(changes, expected_counts):
        changed = source
        for before, after in pairs:
            assert changed.count(before) == count, (kind,name,before)
            changed = changed.replace(before, after)
        yield name, changed.encode()

def control_worker(kind, report_path, output):
    report = json.loads(report_path.read_bytes())
    loaded = HELPERS[kind].Loaded(report)
    try:
        if kind == "donor":
            execute_donor(output, loaded)
        else:
            execute_pmm(output, loaded)
    except AssertionError:
        loaded.check()
        with gzip.open(output / "observations.jsonl.gz", "rt") as stream:
            rows = [json.loads(line) for line in stream]
        assert rows
        print(json.dumps(dict(status="DETECTED", calls_before_detection=len(rows),
                              last_observation=rows[-1]), sort_keys=True))
        return
    raise AssertionError("Compiled incorrect provider was accepted")

def replay_donor(path, expect_failure=False):
    count = 0
    mismatch = None
    with gzip.open(path, "rt") as stream:
        for index, item in enumerate(model.cases()):
            line = next(stream, None)
            if line is None:
                break
            observed = json.loads(line)
            expected = model.expected_record(index, item)
            count += 1
            if observed != expected:
                assert expect_failure and mismatch is None
                mismatch = dict(index=index, expected=expected, observed=observed)
                assert stream.read() == ""
                break
        else:
            assert stream.read() == ""
    if expect_failure:
        assert mismatch is not None
    else:
        assert count == sum(1 for _ in model.cases()) and mismatch is None
    return count, mismatch

def replay_pmm_failure(path):
    count, mismatch = 0, None
    with gzip.open(path, "rt") as stream:
        for line in stream:
            row = json.loads(line)
            req, reply, state = (bytes.fromhex(row[key]) for key in ("request","reply_before","state_before"))
            expected = legacy.oracle(req,reply,state)
            actual = (row["status"],bytes.fromhex(row["reply_after"]),bytes.fromhex(row["state_after"]))
            assert row["index"] == count and row["expected_status"] == expected[0]
            assert row["request_after"] == row["request"]
            assert row["guards_before"] == row["guards_after"] and row["guards_ok"]
            count += 1
            if actual != expected:
                assert not row["pass"] and mismatch is None
                mismatch = row
                assert stream.read() == ""
                break
            assert row["pass"]
    assert mismatch is not None
    return count, mismatch

def replay(report):
    output = Path(report["output"])
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    for group in ("source_inputs","artifacts"):
        for row in report[group].values():
            assert native.identity(row["path"]) == row
    for kind in ("donor","pmm"):
        HELPERS[kind].verify_build(report["build"][kind])
    count, _ = replay_donor(output / "donor-observations/observations.jsonl.gz")
    assert count == report["execution"]["donor"]["native_calls"]
    old = pmm_saved.replay_trace(output / "pmm-observations/observations.jsonl.gz")
    assert old == report["execution"]["pmm"]
    with gzip.open(output / "pmm-observations/alignment.jsonl.gz","rt") as stream:
        align_count = 0
        for expected in pmm_alignment_cases():
            assert json.loads(next(stream)) == expected
            align_count += 1
        assert stream.read() == ""
    assert align_count == report["execution"]["alignment"]["native_calls"]
    assert report["protected"] == json.loads((output / "protected.stdout").read_bytes())
    assert report["protected"]["calls"] == 42 and report["protected"]["status"] == "PASS"
    expected_controls = [(kind,name,source) for kind in ("donor","pmm")
                         for name,source in control_sources(kind)]
    assert [(r["kind"],r["name"]) for r in report["controls"]] == [(k,n) for k,n,_ in expected_controls]
    for control, (_,_,expected_source) in zip(report["controls"],expected_controls):
        kind = control["kind"]
        stored = Path(control["build_report"]["path"])
        assert native.identity(stored) == control["build_report"]
        control_build = json.loads(stored.read_bytes())
        HELPERS[kind].verify_build(control_build)
        assert Path(control_build["source"]["path"]).read_bytes() == expected_source
        log = Path(control["log"]["path"])
        assert native.identity(log) == control["log"]
        observed_count, mismatch = (replay_donor(log, True) if kind == "donor" else replay_pmm_failure(log))
        actual_last = mismatch["observed"] if kind == "donor" else mismatch
        assert actual_last == control["execution"]["last_observation"]
        assert observed_count == control["execution"]["calls_before_detection"]
        assert control["execution"]["status"] == "DETECTED"
    return dict(status="PASS", donor_records=count, pmm_records=old["native_calls"],
                alignment_records=align_count, controls_checked=len(report["controls"]),
                pmm_catalog_reconstructed=True,pmm_sequence_continuity_checked=True,
                new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)

def child(output, label, args, timeout=300):
    result = subprocess.run([sys.executable,"-I","-S","-B",str(Path(__file__).resolve()),*args],
                            capture_output=True,text=True,timeout=timeout)
    (output / (label + ".stdout")).write_text(result.stdout)
    (output / (label + ".stderr")).write_text(result.stderr)
    assert result.returncode == 0 and not result.stderr, (label,result.returncode,result.stderr)
    return json.loads(result.stdout)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",required=True,type=Path)
    parser.add_argument("--compiler-directory",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),
                guest_executions=0,default_runtime_integrated=False,full_linux_acceptance="HOLD")
    native.save(output / "report.json",report)
    try:
        for path, expected in author.outputs().items():
            assert (ROOT/path).read_text() == expected
        source_paths = list(author.outputs()) + [
            "tools/author_linux_bitmap_zero_area_v1.py",
            "tests/linux_bitmap_zero_area_v1_cases.py",
            "tests/test_linux_bitmap_zero_area_v1_models.py",
            "tests/test_linux_bitmap_zero_area_v1_native.py",
            "tests/hia_primitives_native.py","tests/test_pmm_contiguous.py",
            "tests/pmm_contiguous_catalog_replay.py","tests/test_pmm_contiguous_catalog_replay.py",
            "src/pmm_contiguous.hepta",
            "compatibility/native-linux-bitmap-zero-area-v1-linux-source-lock.json"]
        report["source_inputs"]={p:native.identity(ROOT/p) for p in source_paths}
        report["build"]={kind:HELPERS[kind].build(output/(kind+"-build"),source,SPECS[kind],
                                                args.core_compiler,args.compiler_directory)
                         for kind,source in SOURCES.items()}
        native.save(output / "worker-input.json",report["build"])
        (output/"donor-observations").mkdir()
        (output/"pmm-observations").mkdir()
        report["execution"]=child(output,"worker",["--worker",str(output)])
        report["protected"]=child(output,"protected",["--protected",str(output)])
        controls=output/"controls"
        controls.mkdir()
        report["controls"]=[]
        for kind in ("donor","pmm"):
            for name,source in control_sources(kind):
                key=kind+"-"+name
                path=controls/(key+".hepta")
                path.write_bytes(source)
                directory=controls/key
                built=HELPERS[kind].build(directory,path,SPECS[kind],args.core_compiler,args.compiler_directory)
                observations=directory/"observations"
                observations.mkdir()
                execution=child(directory,"control",["--control",kind,str(directory/"report.json"),str(observations)])
                report["controls"].append(dict(kind=kind,name=name,
                    build_report=native.identity(directory/"report.json"),
                    log=native.identity(observations/"observations.jsonl.gz"),execution=execution))
        report["artifacts"]={str(p.relative_to(output)):native.identity(p)
                             for p in sorted(output.rglob("*"))
                             if p.is_file() and p != output/"report.json"}
        report["status"]="PASS"
        report["replay"]=replay(report)
    except BaseException as error:
        report["status"]="FAIL"
        report["error"]=repr(error)
        raise
    finally:
        native.save(output/"report.json",report)
    print(json.dumps(report,sort_keys=True,indent=2))

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--worker":
        worker(Path(sys.argv[2]))
    elif len(sys.argv)==3 and sys.argv[1]=="--protected":
        protected_worker(Path(sys.argv[2]))
    elif len(sys.argv)==5 and sys.argv[1]=="--control":
        control_worker(sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
    elif len(sys.argv)==3 and sys.argv[1]=="--verify-saved":
        report=json.loads((Path(sys.argv[2])/"report.json").read_bytes())
        print(json.dumps(replay(report),sort_keys=True))
    else:
        main()
