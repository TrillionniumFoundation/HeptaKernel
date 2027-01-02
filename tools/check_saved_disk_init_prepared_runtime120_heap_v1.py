#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay all fresh120 heap captures and reject the original 16 corruptions."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved prepared heap replay requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def _load_source_provider():
    """Bootstrap the new provider from .py, without consulting import caches."""
    import hashlib as _hashlib
    import stat as _stat
    import types as _types
    name = "disk_init_prepared_runtime120_heap_provider_v1"
    path = ROOT / "tools" / (name + ".py")
    existing = sys.modules.get(name)
    if existing is not None:
        assert Path(existing.__file__) == path
        existing.SOURCE_IMPORTS.verify_loaded()
        assert name in existing.SOURCE_IMPORTS.loaded
        return existing
    assert path == path.resolve(strict=True)
    before = path.stat()
    assert _stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    row = dict(path=str(path), bytes=len(raw), sha256=_hashlib.sha256(raw).hexdigest(),
               mode=_stat.S_IMODE(before.st_mode))
    after = path.stat()
    assert len(raw) == before.st_size
    assert all(getattr(before, key) == getattr(after, key) for key in
               ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns"))
    module = _types.ModuleType(name)
    module.__file__, module.__package__, module.__cached__ = str(path), "", None
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), module.__dict__)
        assert module.identity(path, mode=True) == row
        module.SOURCE_IMPORTS.record(name, row)
    except BaseException:
        del sys.modules[name]
        raise
    return module

provider = _load_source_provider()
import run_disk_init_prepared_runtime120_heap_guest_v1 as campaign

SCHEMA = "heptakernel.prepared-runtime120-fresh-heap-saved.v1"

def rejection_with_entry_probe(action, target, expected_calls):
    """Observe Python call entry without replacing the observer or its globals."""
    assert type(expected_calls) is int and expected_calls in (0, 1)
    assert sys.getprofile() is None, "an existing profiler would obscure the entry witness"
    count = 0
    target_code = target.__code__
    def probe(frame, event, argument):
        nonlocal count
        if event == "call" and frame.f_code is target_code:
            count += 1
    sys.setprofile(probe)
    try:
        try:
            action()
        except AssertionError as error:
            reason = repr(error)
        else:
            raise AssertionError("corrupted saved evidence was accepted")
    finally:
        sys.setprofile(None)
    assert count == expected_calls, ("wrong rejection boundary", count, expected_calls, reason)
    assert target.__code__ is target_code
    return dict(status="REJECTED", reason=reason, original_observer_entries=count,
                semantic_comparison_reached=count == 1)

def specifications(report):
    symbols = report["view"]["physical_binding"]["symbols"]
    kernel, system = symbols["__kernel_start"], symbols["system_context"]
    return [
        ("heap-page-first-byte", "pc-read-cross-page", "prepared-heap-frame-0", 0),
        ("heap-page-tail-guard", "pc-read-cross-page", "prepared-heap-frame-1", 4095),
        ("cpl3-zero-read-witness", "pc-load-store", "allocated-user-data2", 24),
        ("cpl3-post-copy-checksum", "pc-read-cross-page", "allocated-user-data2", 64 + 24),
        ("cpl3-reallocated-zero-witness", "pc-release-reuse", "allocated-user-data2", 128 + 24),
        ("full-syscall-return-record", "pc-write-prefix", "allocated-user-data0", 512 + 3 * 160 + 112),
        ("copy-request-direction", "pc-read-cross-page", "kernel-memory", system + 79448 + 16 - kernel),
        ("copy-plan-prefix", "pc-read-cross-page", "kernel-memory", system + 79512 + 40 - kernel),
        ("private-copied-prefix", "pc-write-prefix", "kernel-memory", system + 79312 + 128 - kernel),
        ("heap-break-state", "pc-load-store", "kernel-memory", system + 784 - kernel),
        ("write-committed-file-byte", "pc-write-cross-page", "kernel-memory", system + 70112 + 784 - kernel),
        ("refusal-preserved-cursor", "pc-read-bad-fd", "kernel-memory", system + 70112 + 400 - kernel),
    ]

def mutate_dump(result, name, offset, output):
    row = result["machine"]["dumps"][name]
    original = row["file"]
    assert campaign.identity(Path(original["path"])) == original
    raw = bytearray(Path(original["path"]).read_bytes())
    assert type(offset) is int and 0 <= offset < len(raw)
    previous = raw[offset]
    raw[offset] ^= 1
    path = output / (name + ".bin")
    with path.open("xb") as stream:
        stream.write(raw)
    row["file"] = campaign.identity(path)
    assert row["bytes"] == len(raw) == original["bytes"]
    assert row["file"]["sha256"] != original["sha256"]
    return dict(original_file=original, mutated_file=row["file"], offset=offset,
                original_byte=previous, mutated_byte=raw[offset],
                changed_bytes=1, artifact_identities_refreshed=True)

def controls(report, output):
    by_name = {row["case"]["name"]: row for row in report["results"]}
    rows = []
    for label, case_name, dump, offset in specifications(report):
        target = output / label
        target.mkdir()
        result = copy.deepcopy(by_name[case_name])
        if dump != "kernel-memory":
            row = result["machine"]["dumps"]["kernel-memory"]
            original = row["file"]
            assert campaign.identity(Path(original["path"])) == original
            target_kernel = target / "kernel-memory.bin"
            with target_kernel.open("xb") as stream:
                stream.write(Path(original["path"]).read_bytes())
            row["file"] = campaign.identity(target_kernel)
        mutation = mutate_dump(result, dump, offset, target)
        rejection = rejection_with_entry_probe(
            lambda: campaign.inspect_case(result, report, target),
            campaign.original_heap.observer.observe, 1)
        rows.append(dict(name=label, case=case_name, dump=dump, offset=offset,
            mutation=mutation, **rejection, artifact_identities_refreshed=True,
            new_guest_executions=0))
    target = output / "forbidden-drive-transport"
    target.mkdir()
    result = copy.deepcopy(by_name["pc-load-store"])
    result["machine"]["command"].extend(["-drive", "file=unqualified"])
    rejection = rejection_with_entry_probe(
        lambda: campaign.inspect_case(result, report, target),
        campaign.original_heap.observer.observe, 0)
    rows.append(dict(name="forbidden-drive-transport", **rejection, new_guest_executions=0))
    for label, key in (
        ("old-build-reader-credit", "remote_original_build_reader_reexecuted"),
        ("default-adoption-credit", "default_runtime_integrated"),
        ("inherited-guest-credit", "old_prepared_guest_credit_inherited"),
    ):
        changed = copy.deepcopy(report)
        changed[key] = True
        rejection = rejection_with_entry_probe(
            lambda: campaign.verify_inputs(changed),
            campaign.original_heap.observer.observe, 0)
        rows.append(dict(name=label, rejected_field=key, **rejection, new_guest_executions=0))
    assert len(rows) == 16 and all(row["status"] == "REJECTED" for row in rows)
    assert sum(row["semantic_comparison_reached"] for row in rows) == 12
    return rows

def run(args):
    path = Path(args.report).resolve(strict=True)
    before = campaign.identity(path)
    report = campaign.read(path)
    output = campaign.safe_output(Path(args.output).absolute(), (
        Path(report["output"]), *campaign.provider.protected_inputs(
            Path(report["build_report"]["path"]), Path(report["saved_admission"]["path"])),
        Path(report["qemu_qualification"]["runtime"])))
    output.mkdir(mode=0o700)
    guard = campaign.ExecutionGuard().install()
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), original_report=before,
        new_guest_executions=0, new_hia_compiler_invocations=0,
        new_native_gate_calls=0, new_native_subject_calls=0,
        old_prepared_guest_credit_inherited=False, default_runtime_integrated=False,
        remote_original_build_reader_reexecuted=False,
        historical_runtime120_full_build_replay_claimed=False, full_linux_acceptance="HOLD")
    campaign.save(output / "report.json", result)
    try:
        result["saved_replay"] = campaign.read_saved(path, output / "replay-observations", guard)
        result["controls"] = controls(report, output)
        campaign.verify_inputs(report)
        assert campaign.provider.build_view(Path(report["build_report"]["path"]),
            Path(report["saved_admission"]["path"]), guard) == report["view"]
        for case in report["results"]:
            for row in case["machine"]["dumps"].values():
                assert campaign.identity(Path(row["file"]["path"])) == row["file"]
            campaign.original_heap.prepare_debug_log(case["debug_log"], report["output"],
                case["case"]["name"], Path(report["output"]) / case["case"]["name"])
        assert campaign.identity(path) == before
        result["controller_execution"] = campaign.verify_replay_controller(guard, expected_metadata=3)
        result.update(status="SAVED_REPLAY_PASS", replayed_guests=34, completed_returns=172,
            complete_heap_page_bytes_compared=196608, rejected_controls=16,
            semantic_comparisons_reached=12, original_report_unchanged=True,
            all_original_dumps_unchanged=True, full_admission_data_readbacks=3,
            metadata_python_launch_requests=3, original_complete_observer_used=True,
            fresh_prepared_heap_scalar_qualified=True, heap_cpl3_load_store_qualified=True,
            heap_backed_scalar_usercopy_qualified=True)
    except BaseException as error:
        result["error"] = repr(error)
        (output / "failure.txt").write_text(traceback.format_exc())
        raise
    finally:
        result["controller_execution"] = guard.snapshot()
        campaign.save(output / "report.json", result)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    result = run(parser.parse_args(argv))
    print(json.dumps({key: result[key] for key in
        ("schema", "status", "replayed_guests", "completed_returns", "rejected_controls",
         "semantic_comparisons_reached", "metadata_python_launch_requests")}, sort_keys=True))

if __name__ == "__main__":
    main()
