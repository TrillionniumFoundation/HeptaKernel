#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-only checks for the fresh120 complete shared-VM consumer."""
from __future__ import annotations
import argparse
import copy
import ctypes
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
def no_native_or_process(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.spawn", "os.fork", "os.forkpty", "ctypes.dlopen",
                 "ctypes.dlsym", "ctypes.call_function"):
        raise AssertionError("Shared-VM metadata tests forbid execution: " + event)
sys.addaudithook(no_native_or_process)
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

import run_disk_init_prepared_runtime120_shared_vm_guest_v1 as campaign
import check_saved_disk_init_prepared_runtime120_shared_vm_v1 as saved
ACTUAL_BUILD = ACTUAL_QEMU = ACTUAL_QEMU_REPORT = None

def source_scope():
    return dict(full_linux_acceptance="HOLD", **{key: False for key in campaign.SCOPE_FALSE})

def results():
    return [dict(case=case, status="PASS", guest_executions=1,
                 observations=dict(completed_returns=case["prefix"] if case["kind"] == "positive" else 0))
            for case in campaign.cases()]

def control_rows():
    rows = []
    for name in saved.CONTROL_NAMES:
        width, mask = saved.CONTROL_WORDS[name]
        accepted = name in saved.ALLOWED_AD_CONTROLS
        rows.append(dict(name=name, width=width, offset=3, old=0x7e, new=0x7e ^ mask,
            accepted=accepted, expected_accepted=accepted, guest_executions=0,
            original_bytes_unchanged=True, error=None if accepted else "original byte comparison failed"))
    return rows

def write_journal(folder, rows):
    (folder / "qmp.jsonl").write_bytes(b"".join(
        json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n" for row in rows))

def qmp_fixture(folder):
    cpu, pic, dump = folder / "cpu-registers.txt", folder / "pic-registers.txt", folder / "memory.bin"
    cpu.write_bytes(b"RIP=0000000000400020\r\nRFLAGS=0000000000000002\r\n")
    pic.write_bytes(b"pic0: irr=00 imr=ff isr=00\r\n")
    dump.write_bytes(bytes(range(16)))
    machine = dict(cpu_registers_snapshot=campaign.identity(cpu), pic_registers_snapshot=campaign.identity(pic),
        dumps={"memory": dict(address=0x1000, bytes=16, file=campaign.identity(dump), monitor_response="")})
    rows = [dict(kind="greeting", monotonic_ns=1,
        value={"QMP": {"version": {"qemu": dict(major=10, minor=0, micro=13)}, "capabilities": []}})]
    operations = [
        ("qmp_capabilities", None, {}), ("stop", None, {}),
        ("human-monitor-command", {"command-line": "info registers"}, cpu.read_bytes().decode()),
        ("human-monitor-command", {"command-line": "info pic"}, pic.read_bytes().decode()),
        ("human-monitor-command", {"command-line": f'pmemsave 0x1000 16 "{dump}"'}, ""),
        ("query-status", None, {"running": False, "status": "paused"}), ("quit", None, {})]
    for ident, (execute, arguments, result) in enumerate(operations, 1):
        value = dict(execute=execute, id=ident)
        if arguments is not None: value["arguments"] = arguments
        rows.append(dict(kind="request", monotonic_ns=len(rows) + 1, value=value))
        rows.append(dict(kind="response", monotonic_ns=len(rows) + 1, value={"return": result, "id": ident}))
    write_journal(folder, rows)
    return machine, rows

class MatrixTests(unittest.TestCase):
    def test_complete_original_matrix_and_372_returns(self):
        cases = campaign.cases()
        self.assertEqual(cases, campaign.original.cases())
        self.assertEqual(len(cases), 35)
        self.assertEqual(sum(c["kind"] == "positive" for c in cases), 27)
        self.assertEqual(sum(c["kind"] != "positive" for c in cases), 8)
        self.assertEqual(sum(c["prefix"] for c in cases if c["kind"] == "positive"), 372)

    def test_all_23_prefixes_and_four_board_variant_full_cases(self):
        cases = campaign.cases()
        prefixes = [c for c in cases if c["name"].startswith("pc-prefix-")]
        self.assertEqual([c["prefix"] for c in prefixes], list(range(1, 24)))
        full = [c for c in cases if c["kind"] == "positive" and c["prefix"] == 24]
        self.assertEqual({(c["board"], c["variant"]) for c in full},
                         {("pc", "a"), ("pc", "b"), ("q35", "a"), ("q35", "b")})
        for c in full:
            self.assertEqual((c["ram_mib"], c["block_size"], c["module_bytes"]),
                (64, 1024, 0) if c["variant"] == "a" else (32, 4096, 1024))

    def test_refusals_retain_both_boards_low_ram_and_module_overlap(self):
        refusals = [c for c in campaign.cases() if c["kind"] != "positive"]
        self.assertEqual({(c["board"], c["kind"]) for c in refusals if c["kind"] in
            ("missing-second", "bad-elf", "bad-layout")},
            {(b, k) for b in ("pc", "q35") for k in ("missing-second", "bad-elf", "bad-layout")})
        self.assertEqual(next(c for c in refusals if c["name"] == "pc-low-ram")["ram_mib"], 8)
        self.assertEqual(next(c for c in refusals if c["name"] == "q35-module-overlap")["module_bytes"], 2 * 1024**2)

    def test_shared_vm_does_not_inherit_heap_scalar_qualification(self):
        self.assertFalse({c["name"] for c in campaign.cases()} & {c["name"] for c in campaign.common.cases()})
        report = source_scope()
        campaign.authority_scope(report)
        self.assertIs(report["heap_cpl3_load_store_qualified"], False)
        self.assertIs(report["heap_backed_scalar_usercopy_qualified"], False)

    def test_all_scope_credit_flags_remain_false(self):
        for name in campaign.SCOPE_FALSE:
            with self.subTest(name=name):
                row = source_scope(); row[name] = True
                with self.assertRaises(AssertionError): campaign.authority_scope(row)
        row = source_scope(); row["full_linux_acceptance"] = "PASS"
        with self.assertRaises(AssertionError): campaign.authority_scope(row)

    def test_exact_order_full_u64_and_refusal_return_counts(self):
        self.assertEqual(campaign.totals(results()),
            dict(guest_executions=35, positive_guests=27, refusal_guests=8, completed_returns=372))
        for index, value in ((0, (1 << 32) + 24), (0, True), (34, 1)):
            with self.subTest(index=index, value=value):
                rows = results(); rows[index]["observations"]["completed_returns"] = value
                with self.assertRaises(AssertionError): campaign.totals(rows)
        for rows in (results()[:-1], list(reversed(results()))):
            with self.assertRaises(AssertionError): campaign.totals(rows)

    def test_boolean_guest_count_and_failed_case_cannot_pass(self):
        for key, value in (("guest_executions", True), ("status", "FAIL")):
            rows = results(); rows[0][key] = value
            with self.assertRaises(AssertionError): campaign.totals(rows)

    def test_original_six_sources_and_function_objects_preserved(self):
        binding = campaign.source_binding()
        self.assertEqual(set(binding["original_sources"]), set(campaign.ORIGINAL_PINS))
        self.assertIs(binding["original_function_objects_replaced"], False)
        self.assertIs(binding["original_module_globals_replaced"], False)
        self.assertIs(campaign.original, campaign.common.original_heap.retained)
        self.assertEqual(campaign.FUNCTION_OBJECTS,
            tuple((f, f.__code__, f.__globals__) for f in campaign.ORIGINAL_FUNCTIONS))

class ControlsTests(unittest.TestCase):
    def test_all_19_exact_controls_have_17_refusals_and_two_allowed_ad(self):
        rows = control_rows()
        saved.validate_controls(rows)
        self.assertEqual(sum(r["accepted"] for r in rows), 2)
        self.assertEqual(sum(not r["accepted"] for r in rows), 17)

    def test_missing_duplicate_or_reordered_control_rejected(self):
        all_rows = control_rows()
        for rows in (all_rows[:-1], all_rows + [all_rows[-1]], list(reversed(all_rows))):
            with self.assertRaises(AssertionError): saved.validate_controls(rows)

    def test_wrong_width_mask_or_full_u64_rejected(self):
        for key, value in (("width", 8), ("offset", -1), ("old", True), ("new", 1 << 64), ("new", 0x7e ^ 2)):
            rows = control_rows(); rows[0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                saved.validate_controls(rows)

    def test_each_control_requires_original_boolean_outcome(self):
        for index in range(19):
            rows = control_rows(); rows[index]["accepted"] = not rows[index]["accepted"]
            with self.subTest(index=index), self.assertRaises(AssertionError): saved.validate_controls(rows)
        rows = control_rows(); rows[0]["accepted"] = 0
        with self.assertRaises(AssertionError): saved.validate_controls(rows)

    def test_control_cannot_execute_guest_or_modify_original(self):
        for key, value in (("guest_executions", 1), ("guest_executions", False),
                           ("original_bytes_unchanged", False), ("error", None)):
            rows = control_rows(); rows[0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                saved.validate_controls(rows)

    def artifact(self, root):
        original, changed = root / "original.bin", root / "changed.bin"
        raw = bytes((i * 37 + 11) & 255 for i in range(4096))
        original.write_bytes(raw)
        offset = len(raw) - 8
        old = int.from_bytes(raw[offset:], "little")
        altered = bytearray(raw); altered[offset:] = (old ^ 4096).to_bytes(8, "little")
        changed.write_bytes(altered)
        return dict(name="heap-leaf-wrong-backing", offset=offset, width=8, old=old, new=old ^ 4096,
                    original=campaign.identity(original), changed=campaign.identity(changed)), raw

    def test_last_word_control_preserves_every_other_byte(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); row, raw = self.artifact(root)
            saved.verify_control_artifact(row)
            self.assertEqual((root / "original.bin").read_bytes(), raw)
            self.assertGreater(row["old"], 1 << 32)

    def test_refreshed_identity_cannot_hide_additional_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); row, raw = self.artifact(root)
            changed = root / "changed.bin"; bad = bytearray(changed.read_bytes()); bad[0] ^= 1
            changed.write_bytes(bad); row["changed"] = campaign.identity(changed)
            with self.assertRaisesRegex(AssertionError, "outside the exact original control"):
                saved.verify_control_artifact(row)

    def test_shortened_or_mislabeled_control_dump_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); row, raw = self.artifact(root)
            wrong = copy.deepcopy(row); wrong["offset"] += 1
            with self.assertRaises(AssertionError): saved.verify_control_artifact(wrong)
            changed = root / "changed.bin"; changed.write_bytes(changed.read_bytes()[:-1])
            row["changed"] = campaign.identity(changed)
            with self.assertRaises(AssertionError): saved.verify_control_artifact(row)


class QmpCustodyTests(unittest.TestCase):
    def check_mutation(self, transform):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp); machine, rows = qmp_fixture(folder)
            transform(machine, rows, folder); write_journal(folder, rows)
            with self.assertRaises((AssertionError, KeyError)): campaign.verify_qmp_capture(machine, folder)

    def test_original_journal_and_exact_dump_set_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp); machine, rows = qmp_fixture(folder)
            result = campaign.verify_qmp_capture(machine, folder)
            self.assertEqual(result["requests"], 7)
            self.assertEqual(result["guest_mutation_commands"], 0)
            self.assertTrue(result["exact_dump_command_set"])
            self.assertTrue(result["one_capabilities_and_one_quit"])

    def test_wrong_greeting_or_nonmonotonic_clock_rejected(self):
        self.check_mutation(lambda m, r, p: r[0]["value"]["QMP"]["version"]["qemu"].update(micro=14))
        self.check_mutation(lambda m, r, p: r[5].update(monotonic_ns=0))

    def test_duplicate_request_or_orphan_reply_rejected(self):
        self.check_mutation(lambda m, r, p: r[3]["value"].update(id=1))
        self.check_mutation(lambda m, r, p: r[4]["value"].update(id=99))

    def test_unpaired_command_or_missing_quit_rejected(self):
        self.check_mutation(lambda m, r, p: r.pop())
        self.check_mutation(lambda m, r, p: r[-2]["value"].update(execute="stop"))

    def test_raw_snapshots_match_actual_last_hmp_reply(self):
        self.check_mutation(lambda m, r, p: (p / "cpu-registers.txt").write_bytes(b"forged CPU snapshot"))
        self.check_mutation(lambda m, r, p: (p / "pic-registers.txt").write_bytes(b"forged PIC snapshot"))

    def test_wrong_dump_address_or_forbidden_write_rejected(self):
        self.check_mutation(lambda m, r, p: r[9]["value"]["arguments"].update(
            **{"command-line": f'pmemsave 0x2000 16 "{p / "memory.bin"}"'}))
        self.check_mutation(lambda m, r, p: r[9]["value"]["arguments"].update(**{"command-line": "writeb 0x1000 0"}))

    def test_still_running_or_nonboolean_stopped_rejected(self):
        self.check_mutation(lambda m, r, p: r[12]["value"]["return"].update(running=True))
        self.check_mutation(lambda m, r, p: r[12]["value"]["return"].update(running=0))

    def test_extra_dump_cannot_hide_in_readonly_command_allowlist(self):
        def extra(machine, rows, folder):
            rows[-2:] = [
                dict(kind="request", monotonic_ns=14, value=dict(execute="human-monitor-command", id=7,
                    arguments={"command-line": f'pmemsave 0x2000 16 "{folder / "unrecorded.bin"}"'})),
                dict(kind="response", monotonic_ns=15, value={"return": "", "id": 7}),
                dict(kind="request", monotonic_ns=16, value=dict(execute="quit", id=8)),
                dict(kind="response", monotonic_ns=17, value={"return": {}, "id": 8})]
        self.check_mutation(extra)

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp); machine, rows = qmp_fixture(folder); journal = folder / "qmp.jsonl"
            journal.write_bytes(journal.read_bytes().replace(b'"kind":"request"', b'"kind":"request","kind":"request"', 1))
            with self.assertRaises(AssertionError): campaign.verify_qmp_capture(machine, folder)

    def test_capabilities_first_and_unique(self):
        self.check_mutation(lambda m, r, p: r[1]["value"].update(execute="stop"))
        self.check_mutation(lambda m, r, p: r[3]["value"].update(execute="qmp_capabilities"))

    def test_live_user_capture_cannot_omit_the_original_prediction_inputs(self):
        self.check_mutation(lambda m, r, p: m.update(stopped_reason="user-owned-pause-loop"))

    def test_prediction_cannot_claim_native_pointer_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            directory = folder / "user-memory-prediction"
            directory.mkdir()
            (directory / "prediction.json").write_text(json.dumps(dict(
                from_actual_loader_records_and_independent_allocator=True,
                from_native_claim_receipt=True, physical_frame_contents_used_for_prediction=False)))
            with self.assertRaises(AssertionError):
                campaign.prediction_inputs(dict(stopped_reason="user-owned-pause-loop"), folder, {})


class ZSourceClosureTests(unittest.TestCase):
    def test_actual_original_capture_journals_include_all_four_prediction_dumps(self):
        if ACTUAL_BUILD is None or ACTUAL_QEMU is None or ACTUAL_QEMU_REPORT is None:
            self.skipTest("actual captured campaign enables real transport regression")
        report = provider.read_json(ACTUAL_QEMU_REPORT)
        self.assertIn(report["schema"], (campaign.common.SCHEMA, campaign.SCHEMA))
        self.assertEqual(report["status"], "PASS")
        before = provider.identity(ACTUAL_QEMU_REPORT)
        rows = campaign.prepare_sources(ACTUAL_BUILD, ACTUAL_QEMU)
        guard = campaign.common.ExecutionGuard().install()
        guard.configure(rows)
        symbols = report["view"]["physical_binding"]["symbols"]
        captures = report["results"]
        self.assertIn(len(captures), (34, 35))
        for captured in captures:
            folder = Path(report["output"]) / captured["case"]["name"]
            machine = captured["machine"]
            proof = campaign.verify_qmp_capture(machine, folder, symbols)
            expected = 4 if machine["stopped_reason"] == "user-owned-pause-loop" else 0
            self.assertEqual(proof["prediction_dump_commands"], expected)
            self.assertTrue(proof["exact_dump_command_set"])
        self.assertEqual(provider.identity(ACTUAL_QEMU_REPORT), before)
        self.assertEqual(provider.source_inputs(ACTUAL_BUILD), rows)
        self.assertEqual(guard.events, [])

    def test_full_original_build_and_qualified_runtime_source_closure(self):
        if ACTUAL_BUILD is None or ACTUAL_QEMU is None or ACTUAL_QEMU_REPORT is None:
            self.skipTest("actual build/QEMU arguments enable complete source/metadata checks")
        built = provider.read_json(ACTUAL_BUILD)
        self.assertEqual(len(built["source_inputs"]), 542)
        for name, row in built["source_inputs"].items():
            self.assertEqual(provider.identity(ROOT / name), row)
        rows = campaign.prepare_sources(ACTUAL_BUILD, ACTUAL_QEMU)
        for path in campaign.SOURCE_FILES:
            self.assertEqual(rows[path.relative_to(ROOT).as_posix()], provider.identity(path, mode=True))
        self.assertTrue(set(campaign.ORIGINAL_PINS) <= set(rows))
        guard = campaign.common.ExecutionGuard().install()
        guard.configure(rows)
        report = provider.read_json(ACTUAL_QEMU_REPORT)
        campaign.original.verify_qemu(report["qemu_qualification"])
        self.assertEqual(provider.source_inputs(ACTUAL_BUILD), rows)
        campaign.source_binding()
        self.assertEqual(guard.events, [])
        self.assertFalse(provider.SOURCE_IMPORTS.receipt()["repository_bytecode_cache_authoritative"])

if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--build-report", type=Path)
    parser.add_argument("--qemu-runtime", type=Path)
    parser.add_argument("--qemu-qualification-report", type=Path)
    args, remaining = parser.parse_known_args()
    ACTUAL_BUILD = args.build_report.resolve(strict=True) if args.build_report else None
    ACTUAL_QEMU = args.qemu_runtime.resolve(strict=True) if args.qemu_runtime else None
    ACTUAL_QEMU_REPORT = args.qemu_qualification_report.resolve(strict=True) if args.qemu_qualification_report else None
    unittest.main(argv=[sys.argv[0], *remaining])
