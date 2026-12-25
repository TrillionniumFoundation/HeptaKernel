#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the real two-object device-clear graph and replay complete memory observations."""
from __future__ import annotations

import argparse
from collections import Counter
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Device-clear qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import disk_init_device_prepare_string_v1_build_support as native
import test_disk_init_device_prepare as original
from hia_link_views_support import GuardedView

MASK = (1 << 64) - 1
INVALID = MASK - 21
SEED = b"heptakernel-device-prepare-string-v1"
SCHEMA = "heptakernel.disk-init-device-prepare-string-v1-qualification.v1"


class Buffer:
    def __init__(self, data, alignment):
        self.prefix = bytes([0xA5]) * (32 + alignment)
        self.suffix = bytes([0x5A]) * 32
        self.initial = self.wrap(data)
        self.owner = C.create_string_buffer(self.initial, len(self.initial))
        self.address = C.addressof(self.owner) + len(self.prefix)
        native.require(self.address % 8 == alignment, "Host alignment differs")

    def wrap(self, data):
        return self.prefix + bytes(data) + self.suffix


def malformed_views():
    cases = []
    for index, size in enumerate((512, 256)):
        for bad in (0, 1, size - 1, size + 1, 1 << 32, (1 << 32) + size,
                    1 << 63, (1 << 63) + size, MASK):
            lengths = [512, 256]; lengths[index] = bad
            cases.append(tuple(lengths))
    cases += [(0, 0), (MASK, MASK), ((1 << 32) + 512, (1 << 32) + 256)]
    native.require(len(cases) == len(set(cases)), "Duplicate malformed view")
    return cases


def cases():
    for alignment in range(8):
        for case in original.cases(SEED + bytes([alignment])):
            yield dict(case, alignment=alignment, group="original-model", retained=False)
        for index, lengths in enumerate(malformed_views()):
            yield dict(name=f"full-width-{alignment}-{index}", kind="full-width",
                group="full-width", alignment=alignment, lengths=lengths, retained=False,
                before=original.initial(SEED, f"wide-{alignment}-{index}", counter=MASK))
        before = original.initial(SEED, f"history-{alignment}", counter=MASK - 15)
        for index in range(64):
            yield dict(name=f"history-{alignment}-{index}", kind="history", group=f"history/{alignment}",
                alignment=alignment, lengths=(512, 256), retained=index > 0, before=before)
            _, before = original.prediction(before, (512, 256))


def record(index, case, result, before, after):
    return dict(index=index, name=case["name"], group=case["group"], alignment=case["alignment"],
                lengths=list(case["lengths"]), result=result, before=[x.hex() for x in before],
                after=[x.hex() for x in after])


def expected_record(index, case, *, expected_result=None, expected_after=None):
    value, after = original.prediction(case["before"], case["lengths"])
    if expected_result is not None:
        value, after = expected_result, expected_after
    prefix = lambda data, alignment: bytes([0xA5]) * (32 + alignment) + data + bytes([0x5A]) * 32
    wrap = lambda roots: [prefix(data, (case["alignment"] + 3 * i) % 8) for i, data in enumerate(roots)]
    return record(index, case, value, wrap(case["before"]), wrap(after))


def execute(output, loaded):
    counts, groups, retained = Counter(), Counter(), None
    path = output / "observations.jsonl.gz"
    with path.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as compressed:
        for index, case in enumerate(cases()):
            if case["retained"]:
                native.require(retained is not None, "Missing live history roots")
                roots = retained
                native.require([root.owner.raw for root in roots] ==
                    [root.wrap(data) for root, data in zip(roots, case["before"])], "Live history diverged")
            else:
                roots = [Buffer(data, (case["alignment"] + 3 * i) % 8) for i, data in enumerate(case["before"])]
            before = [root.owner.raw for root in roots]
            result = loaded.function(roots[0].address, case["lengths"][0], roots[1].address, case["lengths"][1])
            observed = record(index, case, result, before, [root.owner.raw for root in roots])
            compressed.write((json.dumps(observed, sort_keys=True) + "\n").encode())
            native.require(observed == expected_record(index, case), "Whole-root observation differs: " + case["name"])
            counts["success" if result == 0 else "shape_refusal"] += 1
            groups[case["group"].split("/")[0]] += 1
            retained = roots
    loaded.check()
    return dict(calls=sum(counts.values()), outcomes=dict(counts), groups=dict(groups),
                whole_allocations_compared=2 * sum(counts.values()), journal=native.identity(path))


def protected_worker(build_report):
    loaded = native.Loaded(json.loads(Path(build_report).read_bytes()))
    invalid = 0; guarded = 0
    system = C.CDLL(None)
    system.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; system.mprotect.restype = C.c_int
    page = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    address = C.addressof(C.c_ubyte.from_buffer(page))
    native.require(system.mprotect(address, mmap.PAGESIZE, 0) == 0, "PROT_NONE setup failed")
    for first, second in malformed_views():
        native.require(loaded.function(address, first, address, second) == INVALID, "Malformed root was touched or admitted")
        invalid += 1
    native.require(system.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0, "Page restoration failed")
    native.require(page[:] == bytes(mmap.PAGESIZE), "Malformed roots modified memory")
    page.close()
    for counter in (0, 1, 255, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK):
        before = original.initial(SEED, f"protected-{counter}", counter=counter)
        views = [GuardedView(data, guard_end=True) for data in before]
        try:
            expected, after = original.prediction(before, (512, 256))
            native.require(loaded.function(views[0].address, 512, views[1].address, 256) == expected,
                           "Guard-boundary result differs")
            for view, data in zip(views, after):
                view.check(data)
            guarded += 1
        finally:
            for view in views:
                view.close()
    loaded.check()
    return dict(status="PASS", invalid_prot_none_calls=invalid, guard_boundary_calls=guarded,
                calls=invalid + guarded)


def refusing_provider(status):
    text = native.PROVIDER_SOURCE.read_text()
    first = text.index("fn native_linux_memset_v1(")
    last = text.index("\nfn native_linux_memcpy_v1(", first)
    stub = ('fn native_linux_memset_v1(root:mutbuf,offset:u64,value:u64,count:u64) -> (u64) effects(read,write,trap) entry(start)\n'
            'block start(root:mutbuf,offset:u64,value:u64,count:u64)\n'
            '  refusal:u64 = const() {"value":' + str(status) + '}\n  ret(refusal)\nend')
    return (text[:first] + stub + text[last:]).encode()


def control_sources():
    raw = native.SOURCE.read_bytes()
    count = b'  clear_count:u64 = const() {"value":256}'
    native.require(raw.count(count) == 1, "Clear count is ambiguous")
    yield dict(name="short-clear", caller=raw.replace(count, count.replace(b'256', b'255')),
               provider=None, status=0, incorrect=True)
    old = b'  branch shapes_ok clear(runtime,device) invalid()\n'
    replacement = b'''  branch shapes_ok skip_control(runtime,device) invalid()
block skip_control(skip_runtime:mutbuf,skip_device:mutbuf)
  extent:usize = buffer.len(skip_runtime)
  skip:bool = compare.eq(extent,extent)
  branch skip publish(skip_runtime) clear(skip_runtime,skip_device)
'''
    native.require(raw.count(old) == 1, "Shape branch is ambiguous")
    yield dict(name="skip-provider", caller=raw.replace(old, replacement), provider=None, status=0, incorrect=True)
    for status, name in ((1 << 32, "provider-high32-refusal"), ((1 << 64) - 256, "provider-negative-refusal")):
        yield dict(name=name, caller=None, provider=refusing_provider(status), status=status, incorrect=False)
    guard = b'  status_ok:bool = compare.eq(status,zero_word)'
    truncated = b'''  status_low:u32 = int.cast(status) {"mode":"wrap"}
  low_zero:u32 = const() {"value":0}
  status_ok:bool = compare.eq(status_low,low_zero)'''
    native.require(raw.count(guard) == 1, "Status guard is ambiguous")
    yield dict(name="truncated-provider-status", caller=raw.replace(guard, truncated),
               provider=refusing_provider(1 << 32), status=1 << 32, incorrect=True)


def control_case(name):
    return dict(name=name, group="control", alignment=5, lengths=(512, 256),
                before=original.initial(SEED, name, counter=MASK, device=bytes([0xE7]) * 256))


def expected_control(control):
    case = control_case(control["name"])
    return expected_record(0, case, expected_result=control["status"], expected_after=case["before"]) if control["status"] else expected_record(0, case)


def run_controls(output, args):
    output.mkdir(); rows = []
    for control in control_sources():
        directory = output / control["name"]
        built = native.build(directory, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir,
            caller_source=control["caller"], provider_source=control["provider"], control_label=control["name"])
        try:
            native.verify(built)
        except ValueError as error:
            native.require(str(error) == "Control graph cannot qualify production", "Unexpected control rejection")
        else:
            raise ValueError("Control graph admitted as production")
        loaded = native.Loaded(built, allow_control=True)
        case = control_case(control["name"])
        roots = [Buffer(data, (case["alignment"] + 3 * i) % 8) for i, data in enumerate(case["before"])]
        before = [root.owner.raw for root in roots]
        result = loaded.function(roots[0].address, 512, roots[1].address, 256)
        observed = record(0, case, result, before, [root.owner.raw for root in roots])
        expected = expected_control(control)
        native.require((observed != expected) == control["incorrect"], "Control did not distinguish behavior: " + control["name"])
        loaded.check()
        rows.append(dict(name=control["name"], incorrect_implementation=control["incorrect"],
            expected=expected, observed=observed, calls=1, build_report=native.identity(directory / "report.json"),
            production_admission_refused=True))
    return rows


def replay(report):
    native.require(report["schema"] == SCHEMA and report["status"] == "PASS", "Incomplete qualification")
    native.require(report["guest_executions"] == 0 and report["default_runtime_integrated"] is False and
                   report["full_linux_acceptance"] == "HOLD", "Qualification scope differs")
    for collection in (report["source_inputs"], report["artifacts"]):
        for row in collection.values():
            native.require(native.identity(row["path"]) == row, "Qualification input changed")
    native.require(native.identity(report["build_report"]["path"]) == report["build_report"], "Build report changed")
    native.verify(json.loads(Path(report["build_report"]["path"]).read_bytes()))
    counts, groups = Counter(), Counter()
    journal = report["host"]["journal"]
    native.require(native.identity(journal["path"]) == journal, "Observation log changed")
    with gzip.open(journal["path"], "rt") as stream:
        for index, case in enumerate(cases()):
            expected = expected_record(index, case)
            native.require(json.loads(next(stream)) == expected, "Saved complete memory differs")
            counts["success" if expected["result"] == 0 else "shape_refusal"] += 1
            groups[case["group"].split("/")[0]] += 1
        native.require(stream.read() == "", "Trailing observations")
    native.require(report["host"] == dict(calls=sum(counts.values()), outcomes=dict(counts), groups=dict(groups),
        whole_allocations_compared=2 * sum(counts.values()), journal=journal), "Saved observation totals differ")
    output = Path(report["output"])
    protected = json.loads((output / "protected.stdout").read_bytes())
    native.require(report["protected"] == protected == dict(status="PASS", invalid_prot_none_calls=len(malformed_views()),
        guard_boundary_calls=8, calls=len(malformed_views()) + 8), "Protected-memory result differs")
    command = json.loads((output / "protected.command.json").read_bytes())
    native.require(command["exit_code"] == 0 and not (output / "protected.stderr").read_bytes(), "Protected process failed")
    controls = list(control_sources())
    native.require([row["name"] for row in report["controls"]] == [control["name"] for control in controls], "Control inventory differs")
    for row, control in zip(report["controls"], controls):
        native.require(native.identity(row["build_report"]["path"]) == row["build_report"], "Control build changed")
        built = json.loads(Path(row["build_report"]["path"]).read_bytes()); native.verify(built, allow_control=True)
        native.require(built["production"] is False and built["control_label"] == control["name"], "Control claim differs")
        for key, expected in (("coordinator", control["caller"] or native.SOURCE.read_bytes()),
                              ("linux-string", control["provider"] or native.PROVIDER_SOURCE.read_bytes())):
            native.require((Path(built["output"]) / "objects" / (key + ".hepta")).read_bytes() == expected, "Control source differs")
        expected = expected_control(control)
        native.require(row["expected"] == expected and row["incorrect_implementation"] == control["incorrect"] and
            (row["observed"] != expected) == control["incorrect"] and row["calls"] == 1 and
            row["production_admission_refused"] is True, "Control outcome differs")
    return dict(status="PASS", saved_observations=sum(counts.values()), protected_observations=protected["calls"],
                controls_checked=len(controls), new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), guest_executions=0,
                  default_runtime_integrated=False, full_linux_acceptance="HOLD")
    try:
        report["source_inputs"] = {str(p.relative_to(ROOT)): native.identity(p) for p in
            (Path(__file__).resolve(), Path(original.__file__).resolve())}
        built = native.build(output / "build", core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
        report["build_report"] = native.identity(output / "build/report.json")
        report["host"] = execute(output, native.Loaded(built))
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--protected-worker", str(output / "build/report.json")]
        worker = subprocess.run(argv, capture_output=True, timeout=60)
        (output / "protected.stdout").write_bytes(worker.stdout); (output / "protected.stderr").write_bytes(worker.stderr)
        native.save(output / "protected.command.json", dict(argv=argv, exit_code=worker.returncode))
        native.require(worker.returncode == 0 and not worker.stderr, "Protected-memory worker failed")
        report["protected"] = json.loads(worker.stdout)
        report["controls"] = run_controls(output / "controls", args)
        native.verify(built)
        report["artifacts"] = {str(p.relative_to(output)): native.identity(p) for p in sorted(output.rglob("*")) if p.is_file()}
        report["status"] = "PASS"
        report["saved"] = replay(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps(dict(status=report["status"], native_calls=report["host"]["calls"],
        protected_calls=report["protected"]["calls"], control_calls=sum(r["calls"] for r in report["controls"]),
        maximum_stack=built["stack"]["required_stack_bytes"], replay=report["saved"]), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    parser.add_argument("--protected-worker", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.protected_worker:
        print(json.dumps(protected_worker(args.protected_worker), sort_keys=True)); return
    if args.verify_only:
        print(json.dumps(replay(json.loads(args.verify_only.read_bytes())), sort_keys=True)); return
    if not all((args.output, args.core_compiler, args.disjoint_compiler_dir)):
        parser.error("qualification requires output and both compilers")
    campaign(args)


if __name__ == "__main__":
    main()
