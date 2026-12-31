#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the HIA user-entry owner and replay its complete saved observations."""
from __future__ import annotations
import argparse
import contextlib
import ctypes as C
import gzip
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("User-entry qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_user_entry_build_support_v1 as native
from hia_object_snapshot import sealed_objects

MASK = (1 << 64) - 1
SIZE = 512
SCHEMA = "heptakernel.disk-init-user-entry-host.v1"
BOUNDARIES = (0, 1, 2, 255, 256, 65535, 65536, (1 << 32) - 1,
              1 << 32, (1 << 32) + 1, (1 << 63) - 1, 1 << 63, MASK - 1, MASK)
BAD_LENGTHS = (0, 1, 16, 104, 111, 511, 513, (1 << 32) + 512,
               (1 << 63) + 512, MASK)
BAD_STAGES = (2, 255, (1 << 32), (1 << 32) + 1, (1 << 63), MASK)
RETAINED_OPERATIONS = ((SIZE, 0), (SIZE, 0), (SIZE, 1), (SIZE, 0),
                       (SIZE, MASK), (0, 0), (SIZE, 1), (SIZE, 0), (SIZE, 1))
sha, identity = native.sha, native.identity


def expected(before, length, stage):
    """Independent complete-byte model of the original PHASE/incq instructions."""
    assert len(before) == SIZE
    if length != SIZE or stage not in (0, 1):
        return MASK - 21, before
    after = bytearray(before)
    after[16:24] = (11 if stage == 0 else 14).to_bytes(8, "little")
    if stage == 0:
        count = (int.from_bytes(before[104:112], "little") + 1) & MASK
        after[104:112] = count.to_bytes(8, "little")
    return stage, bytes(after)


def root_bytes(label, count, phase):
    raw = bytearray(hashlib.shake_256(b"heptakernel-user-entry-v1:" + label.encode()).digest(SIZE))
    struct.pack_into("<Q", raw, 16, phase)
    struct.pack_into("<Q", raw, 104, count)
    return bytes(raw)


def cases():
    rows = []
    for stage in (0, 1):
        for count in BOUNDARIES:
            for phase in (0, 8, 11, 12, 14, 1 << 63, MASK):
                label = f"stage-{stage}-count-{count}-phase-{phase}"
                rows.append(dict(label=label, before=root_bytes(label, count, phase),
                                 length=SIZE, stage=stage))
        for bit in range(64):
            label = f"stage-{stage}-single-bit-{bit}"
            rows.append(dict(label=label, before=root_bytes(label, 1 << bit, MASK ^ (1 << bit)),
                             length=SIZE, stage=stage))
        for length in BAD_LENGTHS:
            label = f"stage-{stage}-invalid-length-{length}"
            rows.append(dict(label=label, before=root_bytes(label, MASK, MASK), length=length, stage=stage))
    for stage in BAD_STAGES:
        for length in (SIZE, 0, MASK):
            label = f"invalid-stage-{stage}-length-{length}"
            rows.append(dict(label=label, before=root_bytes(label, MASK, MASK), length=length, stage=stage))
    assert len({row["label"] for row in rows}) == len(rows)
    return rows


class GuardedRoot:
    def __init__(self, raw, alignment):
        self.prefix = bytes([0x69]) * (32 + alignment)
        self.suffix = bytes([0xb7]) * 32
        self.owner = C.create_string_buffer(self.prefix + raw + self.suffix, len(self.prefix) + SIZE + 32)
        self.pointer = C.addressof(self.owner) + len(self.prefix)

    def complete(self):
        raw = self.owner.raw
        assert raw[:len(self.prefix)] == self.prefix and raw[-32:] == self.suffix
        return raw

    def data(self):
        return self.complete()[len(self.prefix):-32]


@contextlib.contextmanager
def load_function(path):
    original = identity(path)
    parsed = native.elf(Path(path).read_bytes())
    with sealed_objects([Path(path)], [original["sha256"]]) as frozen:
        library = C.CDLL(str(frozen["paths"][0]))
        function = getattr(library, native.EXPORT)
        function.argtypes, function.restype = [C.c_void_p, C.c_uint64, C.c_uint64], C.c_uint64
        base = C.cast(function, C.c_void_p).value - parsed["symbols"][native.EXPORT]["value"]
        section = parsed["sections"][".text"]
        def check_loaded():
            assert identity(path) == original
            assert C.string_at(base + section["address"], section["size"]) == section["data"]
        check_loaded()
        yield function, check_loaded
        check_loaded()


def invoke(function, row, alignment=0, root=None, validate=True):
    allocation = root if root is not None else GuardedRoot(row["before"], alignment)
    before = allocation.data()
    assert before == row["before"]
    complete_before = allocation.complete()
    code, prediction = expected(before, row["length"], row["stage"])
    actual = int(function(allocation.pointer, row["length"], row["stage"]))
    after = allocation.data()
    matches = actual == code and after == prediction
    if validate:
        assert actual == code, (row["label"], "return", actual, code)
        assert after == prediction, (row["label"], "complete runtime")
    return dict(label=row["label"], alignment=alignment, length=row["length"], stage=row["stage"],
                actual=actual, before=complete_before.hex(), after=allocation.complete().hex(),
                prefix_bytes=len(allocation.prefix), data_bytes=SIZE, suffix_bytes=32,
                matches_expected=matches)


def incorrect_variants():
    source = native.SOURCE.read_bytes()
    specs = [
        ("wrong-enter-phase", 'entering_phase:u64 = const() {"value":11}', 'entering_phase:u64 = const() {"value":12}'),
        ("wrong-return-phase", 'failed_phase:u64 = const() {"value":14}', 'failed_phase:u64 = const() {"value":13}'),
        ("wrong-counter-offset", 'count_at:usize = const() {"value":104}', 'count_at:usize = const() {"value":112}'),
        ("missing-increment", 'next:u64 = int.add.wrap(count,one)', 'next:u64 = bit.or(count,count)'),
        ("wrong-fatal-code", 'fatal:u64 = const() {"value":1}', 'fatal:u64 = const() {"value":0}'),
        ("wrong-length", 'wanted:usize = const() {"value":512}', 'wanted:usize = const() {"value":513}'),
        ("truncated-counter", 'count:u64 = call(begin_state,count_at) {"function":"user_entry_read_word"}',
         'full_count:u64 = call(begin_state,count_at) {"function":"user_entry_read_word"}\n  low_count:u32 = int.cast(full_count) {"mode":"wrap"}\n  count:u64 = int.cast(low_count) {"mode":"wrap"}'),
        ("truncated-stage", 'entering:bool = compare.eq(operation,first)',
         'low_stage:u32 = int.cast(operation) {"mode":"wrap"}\n  wide_stage:u64 = int.cast(low_stage) {"mode":"wrap"}\n  entering:bool = compare.eq(wide_stage,first)'),
    ]
    result = {}
    for name, before, after in specs:
        assert source.count(before.encode()) == 1
        result[name] = source.replace(before.encode(), after.encode())
    return result


def protected_refusals(function):
    """Actual PROT_NONE refusals distinguish no-access checks from readable cases."""
    page = mmap.PAGESIZE
    region = mmap.mmap(-1, page, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    sentinel = hashlib.shake_256(b"user-entry-protected-v1").digest(page)
    region[:] = sentinel
    backing = (C.c_ubyte * page).from_buffer(region)
    pointer = C.addressof(backing)
    observations = []
    specifications = [(length, stage, False) for length in BAD_LENGTHS for stage in (0, 1)]
    specifications += [(SIZE, stage, False) for stage in BAD_STAGES]
    specifications += [(SIZE, 0, True)]
    for length, stage, fault in specifications:
        child = os.fork()
        if child == 0:
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                libc = C.CDLL(None, use_errno=True)
                libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
                libc.mprotect.restype = C.c_int
                if libc.mprotect(pointer, page, 0) != 0: os._exit(121)
                result = int(function(pointer, length, stage))
                os._exit(0 if not fault and result == MASK - 21 else 122)
            except BaseException:
                os._exit(123)
        pid, status = os.waitpid(child, 0)
        assert pid == child
        if fault:
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV, status
        else:
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
        assert bytes(region) == sentinel
        observations.append(dict(length=length, stage=stage, wait_status=status,
                                 expected_sigsegv=fault, completed_native_calls=0 if fault else 1,
                                 before=sentinel.hex(), after=bytes(region).hex()))
    del backing
    region.close()
    return observations


def verify_saved(path):
    """Recheck all original root and result records without native execution."""
    path = Path(path).resolve()
    report = json.loads(path.read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert identity(report["build_report"]["path"]) == report["build_report"]
    built = json.loads(Path(report["build_report"]["path"]).read_bytes())
    native.verify(built)
    assert identity(report["trace"]["path"]) == report["trace"]
    fixture = {row["label"]: row for row in cases()}
    observed_labels, flow = set(), {}
    ordinary = continued = complete_bytes = 0
    with gzip.open(report["trace"]["path"], "rt") as stream:
        for line in stream:
            row = json.loads(line)
            before, after = bytes.fromhex(row["before"]), bytes.fromhex(row["after"])
            prefix, suffix = row["prefix_bytes"], row["suffix_bytes"]
            assert prefix == 32 + row["alignment"] and suffix == 32
            assert row["data_bytes"] == SIZE and len(before) == len(after) == prefix + SIZE + suffix
            assert before[:prefix] == after[:prefix] == bytes([0x69]) * prefix
            assert before[-suffix:] == after[-suffix:] == bytes([0xb7]) * suffix
            root_before, root_after = before[prefix:-suffix], after[prefix:-suffix]
            code, prediction = expected(root_before, row["length"], row["stage"])
            assert row["actual"] == code and root_after == prediction and row["matches_expected"] is True
            if row["label"] in fixture:
                case = fixture[row["label"]]
                assert root_before == case["before"] and row["length"] == case["length"] and row["stage"] == case["stage"]
                key = (row["label"], row["alignment"])
                assert key not in observed_labels
                observed_labels.add(key); ordinary += 1
            else:
                assert row["label"].startswith("retained-")
                group, step = row["label"].rsplit("-", 1)
                step = int(step)
                assert group == f"retained-align-{row['alignment']}" and row["alignment"] in (0, 1)
                assert 0 <= step < len(RETAINED_OPERATIONS)
                assert (row["length"], row["stage"]) == RETAINED_OPERATIONS[step]
                if step:
                    assert flow[group][0] + 1 == step and flow[group][1] == root_before
                else:
                    assert group not in flow and root_before == root_bytes(group, MASK - 1, MASK)
                flow[group] = (step, root_after); continued += 1
            complete_bytes += len(before)
    assert observed_labels == {(label, alignment) for label in fixture for alignment in (0, 1)}
    assert ordinary == report["ordinary_native_calls"] and continued == report["retained_native_calls"]
    assert set(flow) == {"retained-align-0", "retained-align-1"}
    assert all(row[0] == len(RETAINED_OPERATIONS) - 1 for row in flow.values())
    assert continued == 2 * len(RETAINED_OPERATIONS)
    assert complete_bytes == report["complete_allocation_bytes_checked"]
    protected = 0
    required_protected = [(length, stage, False) for length in BAD_LENGTHS for stage in (0, 1)]
    required_protected += [(SIZE, stage, False) for stage in BAD_STAGES] + [(SIZE, 0, True)]
    assert [(row["length"], row["stage"], row["expected_sigsegv"]) for row in report["protected"]] == required_protected
    protected_before = hashlib.shake_256(b"user-entry-protected-v1").digest(mmap.PAGESIZE).hex()
    for row in report["protected"]:
        assert row["before"] == row["after"] == protected_before
        status = row["wait_status"]
        if row["expected_sigsegv"]:
            assert row["length"] == SIZE and row["stage"] == 0
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
            assert row["completed_native_calls"] == 0
        else:
            assert row["length"] != SIZE or row["stage"] not in (0, 1)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
            assert row["completed_native_calls"] == 1
            protected += 1
    assert protected == report["protected_native_calls"]
    assert len(report["controls"]) == len(incorrect_variants())
    assert [row["name"] for row in report["controls"]] == list(incorrect_variants())
    for row in report["controls"]:
        assert row["detected"] is True and row["native_calls"] == 1
        assert identity(row["build_report"]["path"]) == row["build_report"]
        control = json.loads(Path(row["build_report"]["path"]).read_bytes())
        native.verify(control)
        assert control["variant"] == row["name"]
        assert Path(control["native"]["path"]).with_suffix(".hepta").read_bytes() == incorrect_variants()[row["name"]]
        observation = row["observation"]
        stage = 1 if row["name"] in ("wrong-return-phase", "wrong-fatal-code") else 0
        if row["name"] == "truncated-stage": stage = 1 << 32
        assert observation["label"] == "control-" + row["name"]
        assert observation["length"] == SIZE and observation["stage"] == stage and observation["alignment"] == 1
        before, after = bytes.fromhex(observation["before"]), bytes.fromhex(observation["after"])
        prefix = observation["prefix_bytes"]
        assert len(before) == len(after) == prefix + SIZE + 32
        assert before[:prefix] == after[:prefix] == b"\x69" * prefix
        assert before[-32:] == after[-32:] == b"\xb7" * 32
        assert before[prefix:-32] == root_bytes(row["name"], MASK, MASK)
        code, prediction = expected(before[prefix:-32], observation["length"], observation["stage"])
        assert observation["actual"] != code or after[prefix:-32] != prediction
        assert observation["matches_expected"] is False
    assert report["runtime_qualified"] is False and report["guest_executions"] == 0
    return dict(status="PASS", observations=ordinary + continued,
                protected_observations=protected, incorrect_variants=len(report["controls"]),
                new_hia_compilers=0, new_native_subject_calls=0, new_guest_executions=0)


def run(output, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), commands=[],
                  runtime_qualified=False, guest_executions=0, full_linux_acceptance="HOLD")
    try:
        built = native.build(output / "build", core_compiler=core_compiler,
                             disjoint_compiler_dir=disjoint_compiler_dir)
        report["build_report"] = identity(output / "build/report.json")
        trace = output / "observations.jsonl.gz"
        ordinary = retained = checked_bytes = 0
        # Keep every sealed-library descriptor alive until all variants finish;
        # the platform dynamic loader can cache an identical memfd pathname.
        with contextlib.ExitStack() as lifetime:
            function, check_loaded = lifetime.enter_context(load_function(built["shared_library"]["path"]))
            with gzip.open(trace, "wt") as stream:
                def record(value):
                    stream.write(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n")
                    return len(bytes.fromhex(value["before"]))
                for case in cases():
                    for alignment in (0, 1):
                        checked_bytes += record(invoke(function, case, alignment))
                        ordinary += 1
                for alignment in (0, 1):
                    group = f"retained-align-{alignment}"
                    live = GuardedRoot(root_bytes(group, MASK - 1, MASK), alignment)
                    for step, (length, stage) in enumerate(RETAINED_OPERATIONS):
                        case = dict(label=f"{group}-{step}", before=live.data(), length=length, stage=stage)
                        checked_bytes += record(invoke(function, case, alignment, root=live))
                        retained += 1
            protected = protected_refusals(function)
            check_loaded()
            controls = []
            for name, source in incorrect_variants().items():
                candidate = native.build(output / "controls" / name, core_compiler=core_compiler,
                                         disjoint_compiler_dir=disjoint_compiler_dir,
                                         raw=source, variant=name)
                wrong, check_wrong = lifetime.enter_context(load_function(candidate["shared_library"]["path"]))
                stage = 1 if name in ("wrong-return-phase", "wrong-fatal-code") else 0
                if name == "truncated-stage": stage = 1 << 32
                case = dict(label="control-" + name, before=root_bytes(name, MASK, MASK),
                            length=SIZE, stage=stage)
                observation = invoke(wrong, case, alignment=1, validate=False)
                assert observation["matches_expected"] is False, name
                check_wrong()
                controls.append(dict(name=name, detected=True, native_calls=1, observation=observation,
                                     build_report=identity(output / "controls" / name / "report.json")))
            check_loaded()
        report.update(status="PASS", trace=identity(trace), ordinary_native_calls=ordinary,
                      retained_native_calls=retained, complete_allocation_bytes_checked=checked_bytes,
                      protected=protected, protected_native_calls=sum(x["completed_native_calls"] for x in protected),
                      controls=controls, incorrect_native_calls=len(controls),
                      new_hia_compiler_invocations=3 * (1 + len(controls)),
                      subject_hia_compiler_invocations=2 * (1 + len(controls)),
                      gate_hia_compiler_invocations=1 + len(controls),
                      new_native_prelink_invocations=1 + len(controls),
                      stack=built["stack"])
        native.write_json(output / "report.json", report)
        replay = verify_saved(output / "report.json")
        native.write_json(output / "saved-replay.json", replay)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        native.write_json(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-only", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.core_compiler is None and args.disjoint_compiler_dir is None
        result = verify_saved(args.verify_only)
    else:
        assert args.core_compiler is not None and args.disjoint_compiler_dir is not None
        result = run(args.output, args.core_compiler, args.disjoint_compiler_dir)
        result = {key: result[key] for key in ("status", "ordinary_native_calls", "retained_native_calls",
                                               "protected_native_calls", "incorrect_native_calls")}
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__": main()
