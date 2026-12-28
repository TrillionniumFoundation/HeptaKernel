#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify compact memory-start by exact source inversion and native equivalence.

Both ordinary native graphs execute the same five real HIA providers. Only the
memory-start caller changes. Every byte of every observed root is compared,
including private scratch. This host suite does not execute physical guests.
"""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import gzip
import json
import mmap
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Compact equivalence checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_bitmap_pmm_callers_v2_native_support as support
import test_disk_init_memory_start as fixtures
import build_hia_vfs_linked_io as strict
from hia_link_disjoint_support import ExactGuardedView, isolated_call

SCHEMA = "heptakernel.disk-init-memory-start-compact-native.v1"
SOURCE = ROOT / "src/disk_init_memory_start_compact_v1.hepta"
REFERENCE = ROOT / "src/disk_init_memory_start.hepta"
ABI = ROOT / "compatibility/disk-init-memory-start-compact-v1.json"
EXPORT = "native_disk_init_memory_start"
SOURCE_SHA = "8bce7a5c3d69482ffa5b5004e67a81cb9d507f4c31be0dbc64c271b1f1da1d6e"
REFERENCE_SHA = "a98695c3c5db712cdf4149cd5f3423b5d737c8897ce4e7c2b36cf7a2ee3447a6"
PROVIDERS = ("new-boot", "new-claim", "discover", "adapter", "leaf")
MASK = (1 << 64) - 1
SHAPES = [16384, 61504, 32]
SALT = (0x71, 0x82, 0x93)
sha, identity, save = support.sha, support.identity, support.save
SHAPE = b"""  boot_len:usize = buffer.len(boot)
  boot_expected:usize = const() {"value":16384}
  boot_ok:bool = compare.eq(boot_len,boot_expected)
  memory_len:usize = buffer.len(memory)
  memory_expected:usize = const() {"value":61504}
  memory_ok:bool = compare.eq(memory_len,memory_expected)
  counters_len:usize = buffer.len(counters)
  counters_expected:usize = const() {"value":32}
  counters_ok:bool = compare.eq(counters_len,counters_expected)
  data_ok:bool = bool.and(boot_ok,memory_ok)
  shape_ok:bool = bool.and(data_ok,counters_ok)
"""
SHAPE_CALL = b'  shape_ok:bool = call(boot,memory,counters) {"function":"memory_start_shape"}\n'
HELPER = (b"fn memory_start_shape(boot:readbuf,memory:mutbuf,counters:mutbuf) -> (bool) "
          b"effects(read,trap) entry(start)\n"
          b"block start(boot:readbuf,memory:mutbuf,counters:mutbuf)\n" +
          SHAPE + b"  ret(shape_ok)\nend\n")


def replace_once(raw, old, new):
    assert raw.count(old) == 1, old
    return raw.replace(old, new)


def inverse(raw):
    """Undo exactly the three specified pure SSA transformations."""
    assert raw.endswith(HELPER) and raw.count(HELPER) == 1
    raw = raw[:-len(HELPER)]
    raw = replace_once(raw, SHAPE_CALL, SHAPE)
    raw = replace_once(raw,
        b'  pmm_work_len:usize = const() {"value":12288}\n',
        b'  pmm_work_len:usize = const() {"value":12288}\n'
        b'  pmm_metadata_at:usize = const() {"value":0}\n')
    raw = replace_once(raw,
        b"borrow.mut_range(pmm_memory,pmm_count_at,pmm_metadata_len)",
        b"borrow.mut_range(pmm_memory,pmm_metadata_at,pmm_metadata_len)")
    raw = replace_once(raw,
        b'  claim_work_at:usize = const() {"value":49216}\n',
        b'  claim_work_at:usize = const() {"value":49216}\n'
        b'  claim_work_len:usize = const() {"value":12288}\n')
    return replace_once(raw,
        b"borrow.mut_range(claim_memory,claim_work_at,claim_pool_len)",
        b"borrow.mut_range(claim_memory,claim_work_at,claim_work_len)")


def source_binding():
    raw, baseline = SOURCE.read_bytes(), REFERENCE.read_bytes()
    contract = support.read_json(ABI.read_bytes())
    expected = dict(schema="heptakernel.disk-init-memory-start-compact.v1",
        source=str(SOURCE.relative_to(ROOT)), source_sha256=SOURCE_SHA,
        reference_source=str(REFERENCE.relative_to(ROOT)), reference_source_sha256=REFERENCE_SHA,
        export=EXPORT, parameters=["readbuf", "mutbuf", "mutbuf"],
        root_bytes=SHAPES, result="u64", effects=["read", "write", "trap"],
        imports=["native_disk_init_pmm", "native_disk_init_user_memory_claim"])
    for key, value in expected.items():
        assert contract[key] == value, (key, contract.get(key), value)
    assert sha(raw) == SOURCE_SHA and sha(baseline) == REFERENCE_SHA
    assert inverse(raw) == baseline
    assert raw.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n")
    assert re.findall(rb"^exports\(([^)]+)\)$", raw, re.M) == [EXPORT.encode()]
    assert re.findall(rb"^fn ([A-Za-z0-9_]+)\(", raw, re.M) == [
        EXPORT.encode(), b"memory_start_read_word", b"memory_start_write_word", b"memory_start_shape"]
    assert raw.count(b'"function":"memory_start_shape"') == 1
    for name in expected["imports"]:
        assert raw.count(('"function":"' + name + '"').encode()) == 1
    return dict(source=identity(SOURCE), reference_source=identity(REFERENCE), abi=identity(ABI),
        contract=contract, exact_inverse_source_sha256=sha(inverse(raw)),
        inverse_equals_complete_reference_source=True,
        transformations=["extract_exact_readonly_shape_expression",
                         "reuse_same_block_usize_zero_for_pmm_metadata_offset",
                         "reuse_same_block_usize_12288_for_claim_work_length"])


def source_paths():
    paths = {SOURCE, REFERENCE, ABI, Path(__file__).resolve()}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    paths.update(ROOT / name for name in set(support.SOURCE_FILES.values()))
    paths.update(fixtures.native.source_paths())
    paths.add(ROOT / "compatibility/hia-toolchain-lock.json")
    return paths


def freeze_inputs(output):
    rows = {str(path.relative_to(ROOT)): identity(path) for path in sorted(source_paths())}
    for name, row in rows.items():
        path = output / "inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(Path(row["path"]).read_bytes())
        assert sha(path.read_bytes()) == row["sha256"]
    return rows


def verify_inputs(output, report):
    for name, row in report["source_inputs"].items():
        assert identity(ROOT / name) == row, ("changed input", name)
        assert sha((output / "inputs" / name).read_bytes()) == row["sha256"]
    for row in report.get("tools", {}).values():
        assert identity(row["path"]) == row


def initial(case, index):
    counters = struct.pack("<4Q", MASK if index % 2 else 7,
                           0x1020304050607080, index, 0x8090A0B0C0D0E0F0)
    before = [bytes(case["boot"]), bytes(case["memory"]), counters]
    lengths = case.get("lengths", list(map(len, before)))
    # Malformed roots also end exactly at their declared bounds. Shape rejection
    # must preserve the entire actual root, including any added final byte.
    before = [raw[:length] if length <= len(raw) else
              raw + bytes([0xCD]) * (length - len(raw)) for raw, length in zip(before, lengths)]
    assert list(map(len, before)) == lengths
    return before


def check_mapping(row, before, after, index, side):
    size = max(mmap.PAGESIZE, (len(before) + mmap.PAGESIZE - 1) // mmap.PAGESIZE * mmap.PAGESIZE)
    offset = 0 if side == "start" else size - len(before)
    first = bytearray([SALT[index]]) * size
    first[offset:offset + len(before)] = before
    last = bytearray(first)
    last[offset:offset + len(after)] = after
    expected = dict(length=len(before), complete_accessible_bytes=size,
        exact_guard_side=side, readonly=index == 0,
        initial_sha256=sha(first), expected_sha256=sha(last), actual_sha256=sha(last),
        all_bytes_and_canaries_match=True)
    assert row == expected
    if index == 0:
        assert before == after
    return size


class Machine:
    def __init__(self, library):
        self.path = Path(library)
        self.library, self.function, self.check = fixtures.load_function(self.path)

    def call(self, before, side):
        roots = []
        try:
            for index, raw in enumerate(before):
                roots.append(ExactGuardedView(raw, readonly=index == 0, side=side, salt=SALT[index]))
            spans = sorted((root.base, root.base + len(root.mapping)) for root in roots)
            assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
            result = isolated_call(self.function,
                [part for root in roots for part in (root.address, root.length)])
            assert result["signal"] is None and type(result["value"]) is int, result
            after = [root.observed()[root.offset:root.offset + root.length] for root in roots]
            return dict(result=result, after_hex=[raw.hex() for raw in after],
                        mappings=[root.check(raw) for root, raw in zip(roots, after)])
        finally:
            for root in roots:
                root.close()

    def finish(self):
        self.check()
        return dict(library=identity(self.path), complete_loaded_text_unchanged=True)


class Observer:
    def __init__(self, stream, machines=None):
        self.stream, self.machines = stream, machines
        self.rows = 0
        self.counts = collections.Counter()
        self.root_bytes = self.raw_bytes = self.mapping_bytes = 0
        self.modeled_entries = collections.Counter()

    def pair(self, label, before, side, repeated=False):
        lengths = list(map(len, before))
        expected = fixtures.predict(before, lengths)
        if self.machines is None:
            line = self.stream.readline()
            assert line, ("missing trace", self.rows, label)
            row = support.read_json(line)
        else:
            row = dict(index=self.rows, label=label, guard_side=side, lengths=lengths,
                before_hex=[raw.hex() for raw in before],
                observations={name: machine.call(before, side) for name, machine in self.machines.items()})
            self.stream.write(support.canonical(row) + "\n")
        assert set(row) == {"index", "label", "guard_side", "lengths", "before_hex", "observations"}
        assert row["index"] == self.rows and row["label"] == label
        assert row["guard_side"] == side and row["lengths"] == lengths
        assert row["before_hex"] == [raw.hex() for raw in before]
        assert set(row["observations"]) == {"baseline", "compact"}
        observations = row["observations"]
        complete = []
        for name in ("baseline", "compact"):
            observed = observations[name]
            assert set(observed) == {"result", "after_hex", "mappings"}
            result = observed["result"]
            assert result["signal"] is None and type(result["value"]) is int
            assert result["value"] == expected["status"], (label, name, result, expected["status"])
            after = [bytes.fromhex(raw) for raw in observed["after_hex"]]
            assert len(after) == len(before) == len(observed["mappings"]) == 3
            assert list(map(len, after)) == lengths
            assert after[0] == before[0] and after[2] == expected["after"][2]
            for index, (start, end, mapped) in enumerate(zip(before, after, observed["mappings"])):
                self.mapping_bytes += check_mapping(mapped, start, end, index, side)
            if lengths != SHAPES:
                assert after == before
            for start, size in fixtures.GAPS:
                assert after[1][start:start + size] == before[1][start:start + size]
            complete.append(after)
        # No private scratch or I/O range is excluded from this comparison.
        assert complete[0] == complete[1], (label, side, "full native root mismatch")
        assert observations["baseline"]["result"]["value"] == observations["compact"]["result"]["value"]
        self.rows += 1
        self.root_bytes += sum(lengths)
        self.raw_bytes += 3 * sum(lengths)
        self.modeled_entries.update(expected["calls"])
        if not expected["calls"]:
            self.counts["shape_refusals"] += 1
        elif expected["status"] == 0:
            self.counts["successes"] += 1
        elif expected["calls"] == ["pmm"]:
            self.counts["pmm_refusals"] += 1
        else:
            self.counts["claim_refusals"] += 1
        if repeated:
            assert expected["status"] == (-16) & MASK
            self.counts["published_state_repeat_refusals"] += 1
        return complete[0]


def campaign(observer):
    fixtures_count = 0
    for index, case in enumerate(fixtures.real_cases()):
        fixtures_count += 1
        before = initial(case, index)
        for side in ("start", "end"):
            after = observer.pair(case["label"], before, side)
            if case.get("replay"):
                observer.pair(case["label"] + "/repeat", after, side, repeated=True)
    if observer.machines is None:
        assert not observer.stream.readline(), "unexpected extra trace"
    assert fixtures_count > 0
    for name in ("shape_refusals", "successes", "pmm_refusals", "claim_refusals",
                 "published_state_repeat_refusals"):
        assert observer.counts[name] > 0, name
    return dict(status="PASS", original_fixture_cases=fixtures_count,
        paired_observations=observer.rows,
        ordinary_native_calls=0 if observer.machines is None else 2 * observer.rows,
        complete_root_bytes_compared=observer.root_bytes,
        saved_complete_before_and_after_root_bytes=observer.raw_bytes,
        reconstructed_accessible_mapping_bytes=observer.mapping_bytes,
        private_scratch_bytes_excluded=0, results=dict(observer.counts),
        modeled_provider_entries_per_variant=dict(observer.modeled_entries),
        readonly_boot_protected=True, exact_start_and_end_guards=True,
        complete_u64_returns_equal=True)


def compile_and_link(args, output, report):
    assert args.core_compiler and args.views_compiler_directory and args.disjoint_compiler_directory
    core = args.core_compiler.resolve()
    views_dir, disjoint_dir = args.views_compiler_directory.resolve(), args.disjoint_compiler_directory.resolve()
    compilers = dict(core=core, views=views_dir / "compiler-rebuilt-2",
                     disjoint=disjoint_dir / "compiler-rebuilt-2")
    report["tools"] = {name: identity(path) for name, path in compilers.items()}
    report["tools"].update({name: identity(shutil.which(name)) for name in ("ld", "objdump")})
    report["tools"]["python"] = identity(sys.executable)
    report["compiler_qualifications"] = dict(
        views=support.original.views.validate_compiler(views_dir),
        disjoint=support.original.disjoint.validate_compiler(disjoint_dir))
    lock = support.read_json((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    assert sha(core.read_bytes()) == lock["compiler_sha256"]
    objects = output / "objects"
    objects.mkdir()
    report["objects"] = {
        name: support.compile_object(objects, name, compilers["views" if name == "discover" else "disjoint"])
        for name in ("memory-start", *PROVIDERS)}
    compiled = strict.compile_twice(compilers["disjoint"], objects, "compact", SOURCE.read_bytes())
    compact = support.inspect_object(Path(compiled["path"]), "memory-start")
    report["objects"]["compact"] = dict(source=identity(objects / "compact.hepta"),
        compiler=identity(compilers["disjoint"]), **compact)
    report["compact_compilation"] = compiled
    assert (objects / "memory-start.hepta").read_bytes() == REFERENCE.read_bytes()
    assert (objects / "compact.hepta").read_bytes() == SOURCE.read_bytes()
    semantic_abi = lambda path: [{key: value for key, value in row.items() if key != "symbol"}
                                 for row in support.abi_records(path)]
    assert semantic_abi(objects / "memory-start.o") == semantic_abi(objects / "compact.o")
    provider_paths = {name: Path(report["objects"][name]["object"]["path"]) for name in PROVIDERS}
    report["graphs"] = {}
    for variant, caller in (("baseline", "memory-start"), ("compact", "compact")):
        paths = {"memory-start": Path(report["objects"][caller]["object"]["path"]), **provider_paths}
        report["graphs"][variant] = support.link_graph(
            output / variant, paths, core, Path(report["tools"]["ld"]["path"]))
    for name in PROVIDERS:
        assert report["graphs"]["baseline"]["objects"][name] == report["graphs"]["compact"]["objects"][name]
    report["subject_compiler_invocations"] = 14
    report["prelink_gate_compiler_invocations"] = 2
    report["same_five_real_provider_objects"] = True
    return {name: Machine(value["library"]["path"]) for name, value in report["graphs"].items()}


def run(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT), "Evidence must be outside source worktree"
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_only=args.source_only,
        provider_doubles=False, physical_page_contents_accessed=False, guest_executions=0,
        final_eleven_object_stack_qualified=False, default_runtime_installed=False,
        full_linux_acceptance="HOLD")
    try:
        report["binding"] = source_binding()
        report["source_inputs"] = freeze_inputs(output)
        (output / "inverse-reference.hepta").write_bytes(inverse(SOURCE.read_bytes()))
        if args.source_only:
            report.update(status="PASS", ordinary_native_calls=0)
            return report
        machines = compile_and_link(args, output, report)
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8", compresslevel=6) as stream:
            report["campaign"] = campaign(Observer(stream, machines))
        report["loaded_native_text"] = {name: machine.finish() for name, machine in machines.items()}
        report["ordinary_native_calls"] = report["campaign"]["ordinary_native_calls"]
        report["trace"] = identity(output / "calls.jsonl.gz")
        verify_inputs(output, report)
        assert source_binding() == report["binding"]
        report["status"] = "PASS"
        return report
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["artifacts"] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*")) if path.is_file() and path != output / "report.json"}
        save(output / "report.json", report)


def replay(output):
    output = output.resolve()
    report = support.read_json((output / "report.json").read_bytes())
    assert report["schema"] == SCHEMA and report["status"] == "PASS" and not report["source_only"]
    assert source_binding() == report["binding"]
    verify_inputs(output, report)
    for name, row in report["artifacts"].items():
        assert identity(output / name) == row
    assert identity(output / "calls.jsonl.gz") == report["trace"]
    prohibited = []
    def audit(event, arguments):
        if event in ("subprocess.Popen", "ctypes.dlopen", "os.system", "os.fork", "os.posix_spawn"):
            prohibited.append(event)
            raise AssertionError(("execution prohibited during replay", event))
    sys.addaudithook(audit)
    with gzip.open(output / "calls.jsonl.gz", "rt", encoding="utf-8") as stream:
        result = campaign(Observer(stream))
    expected = dict(report["campaign"], ordinary_native_calls=0)
    assert result == expected
    result.update(schema=SCHEMA + ".replay", source_report=identity(output / "report.json"),
        data_only=True, compiler_invocations=0, guest_executions=0, prohibited_execution_events=prohibited)
    assert not prohibited
    target = output / "replay-report.json"
    assert not target.exists()
    save(target, result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--source-only", action="store_true")
    mode.add_argument("--replay", action="store_true")
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--views-compiler-directory", type=Path)
    parser.add_argument("--disjoint-compiler-directory", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = replay(args.output) if args.replay else run(args)
    print(json.dumps({name: result.get(name) for name in
        ("status", "source_only", "ordinary_native_calls", "paired_observations",
         "provider_doubles", "guest_executions", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
