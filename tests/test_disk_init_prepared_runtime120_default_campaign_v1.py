#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure checks for complete default schedules, byte controls and source binding."""
from __future__ import annotations
import copy
import ctypes
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit("Default matrix tests require assertions")
ATTEMPTS = []
def deny_execution(event,args):
    if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
            "os.system","os.exec","os.posix_spawn","os.spawn","os.fork","os.forkpty"):
        ATTEMPTS.append(event)
        raise AssertionError("Pure matrix tests forbid execution: "+event)
if __name__ == "__main__":
    sys.addaudithook(deny_execution)
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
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

import run_disk_init_prepared_runtime120_default_guest_v1 as campaign
import check_saved_disk_init_prepared_runtime120_default_v1 as saved

def complete_results():
    return [dict(case=case,status="PASS",guest_executions=1,
        observations=dict(completed_returns=campaign.expected_returns(case),
            actual_syscalls=campaign.expected_returns(case))) for case in campaign.cases()]

def control_fixture():
    symbols = dict(__kernel_start=0x100000,anon_context=0x200000,system_context=0x300000,
        state=0x400000,native_disk_init_anon_publish=0x500000,kernel_pd=0x600000)
    results = []
    for case in campaign.cases():
        dumps = {name:dict(bytes=size) for name,size in (
            ("kernel-memory",0x600000),("dma-reservation",36864),
            ("allocated-user-data0",4096))}
        if case["suite"] == "usercopy":
            dumps["usercopy-anonymous-02000000"] = dict(bytes=4096)
        elif case["suite"] in ("anon","mprotect"):
            dumps["prepared-default-frame-0"] = dict(bytes=4096)
        results.append(dict(case=case,machine=dict(dumps=dumps)))
    return dict(view=dict(physical_binding=dict(symbols=symbols)),results=results)

class MatrixContractTests(unittest.TestCase):
    def test_original_cases_remain_exact_for_every_suite(self):
        rows = campaign.cases()
        self.assertEqual(len(rows),24)
        for suite in campaign.SUITES:
            actual = [{key:value for key,value in row.items() if key != "suite"}
                for row in rows if row["suite"] == suite]
            self.assertEqual(actual,campaign.retained.cases(suite))
        self.assertEqual(sum(row["kind"] == "positive" for row in rows),16)

    def test_exact_original_total_and_per_suite_returns(self):
        rows = complete_results()
        self.assertEqual(campaign.totals(rows),dict(guest_executions=24,positive_guests=16,
            refusal_guests=8,completed_returns=696))
        actual = {suite:sum(campaign.expected_returns(row["case"]) for row in rows
            if row["case"]["suite"] == suite) for suite in campaign.SUITES}
        self.assertEqual(actual,dict(runtime=308,anon=132,mprotect=140,usercopy=116))

    def test_missing_duplicate_reordered_or_fabricated_case_rejected(self):
        original = complete_results()
        variants = [original[:-1],original+[original[0]],list(reversed(original))]
        changed = copy.deepcopy(original)
        changed[0]["case"]["ram_mib"] = 63
        variants.append(changed)
        for rows in variants:
            with self.subTest(count=len(rows)),self.assertRaises(AssertionError):
                campaign.totals(rows)

    def test_return_count_or_boolean_cannot_replace_real_counts(self):
        for replacement in (0,67,True):
            rows = complete_results()
            rows[0]["observations"]["completed_returns"] = replacement
            with self.subTest(value=replacement),self.assertRaises(AssertionError):
                campaign.totals(rows)

    def test_packed_user_program_plans_preserve_all_original_registers(self):
        for case in campaign.cases():
            rows = campaign.program_plan(case)
            raw = campaign.program_plan_bytes(case,rows)
            fields = ("nr","rdi","rsi","rdx","r10","r8","r9","action")
            if case["suite"] == "runtime":
                self.assertEqual(raw,campaign.original.support.syscall_plan_bytes(rows))
                self.assertEqual(len(raw),len(rows)*48)
            else:
                self.assertEqual(len(raw),len(rows)*64)
                for index,row in enumerate(rows):
                    self.assertEqual(struct.unpack_from("<8Q",raw,index*64),
                        tuple(row[name] for name in fields))

    def test_retained_sources_and_complete_inverse_are_checked(self):
        binding = campaign.source_binding()
        self.assertFalse(binding["original_function_objects_replaced"])
        self.assertFalse(binding["original_module_globals_replaced"])
        self.assertTrue(binding["unchanged_original_workload_schedules"])
        self.assertEqual(campaign.author.check(),binding["observer_derivation"])

class SavedControlContractTests(unittest.TestCase):
    def test_all_four_suites_and_both_private_usercopy_requests_are_covered(self):
        specs = saved.control_specs(control_fixture())
        self.assertEqual(len(specs),36)
        self.assertEqual(sum(row["accepted"] for row in specs),1)
        names = {row["name"] for row in specs}
        for suite in campaign.SUITES:
            for region in ("owner-header","owner-state","private-capture","staged-ledger","table-final-entry"):
                self.assertIn(suite+"-"+region,names)
        self.assertTrue({"usercopy-shared-plan-header","usercopy-shared-plan-tail",
            "usercopy-private-request","usercopy-planner-request","full-context-tail"} <= names)

    def test_dynamic_frames_are_required_for_all_three_dynamic_suites(self):
        for suite in ("anon","mprotect","usercopy"):
            report = control_fixture()
            entry = next(row for row in report["results"] if campaign.case_key(row["case"]) == suite+"/pc-a")
            entry["machine"]["dumps"] = {name:row for name,row in entry["machine"]["dumps"].items()
                if not name.startswith(("prepared-default-frame-","usercopy-anonymous-"))}
            with self.subTest(suite=suite),self.assertRaises(AssertionError):
                saved.control_specs(report)

    def test_changed_extent_outside_recorded_capture_is_rejected(self):
        report = control_fixture()
        for row in report["results"]:
            row["machine"]["dumps"]["kernel-memory"]["bytes"] = 8
        with self.assertRaises(AssertionError):
            saved.control_specs(report)

    def test_exact_control_verifier_rejects_a_second_byte_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            before,after = root/"before.bin",root/"after.bin"
            original = bytes(range(64))
            before.write_bytes(original)
            mutation = bytearray(original);mutation[5] ^= 1
            after.write_bytes(mutation)
            spec = dict(name="isolated-byte",case="runtime/pc-a",dump="kernel-memory",
                offset=5,width=1,mask=1,accepted=False)
            row = dict(spec,expected_accepted=False,original_bytes_unchanged=True,
                guest_executions=0,original=campaign.identity(before),changed=campaign.identity(after),
                old=5,new=4,error="full semantic observer rejected mutation")
            saved.verify_control_artifact(row,spec)
            mutation[6] ^= 1;after.write_bytes(mutation)
            row["changed"] = campaign.identity(after)
            with self.assertRaises(AssertionError):
                saved.verify_control_artifact(row,spec)

    def test_original_dump_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder);before,after = root/"before.bin",root/"after.bin"
            before.write_bytes(bytes(64));after.write_bytes(b"\x01"+bytes(63))
            spec = dict(name="isolated-byte",case="runtime/pc-a",dump="kernel-memory",
                offset=0,width=1,mask=1,accepted=False)
            row = dict(spec,expected_accepted=False,original_bytes_unchanged=True,
                guest_executions=0,original=campaign.identity(before),changed=campaign.identity(after),
                old=0,new=1,error="semantic refusal")
            before.write_bytes(bytes(63)+b"\x01")
            with self.assertRaises(AssertionError):
                saved.verify_control_artifact(row,spec)

    def test_test_process_has_not_attempted_execution(self):
        self.assertEqual(ATTEMPTS,[])

class FixturePayloadCustodyTests(unittest.TestCase):
    def fixture(self, root):
        (root/"program").mkdir()
        (root/"disk").mkdir()
        executable=root/"program/init.elf";payload=root/"disk/vfs-dump-0.bin"
        executable.write_bytes(b"authored executable")
        payload.write_bytes(b"independent disk payload")
        def row(path):
            raw=path.read_bytes()
            return dict(payload_path=str(path),size=len(raw),sha256=campaign.original.sha(raw))
        init=row(executable)
        return dict(program=dict(path=str(executable),bytes=init["size"],sha256=init["sha256"]),
            files={"/bin/init":init,"/vfs/alpha.bin":row(payload)})

    def test_original_init_and_disk_payloads_keep_their_distinct_roots(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fixture=self.fixture(root)
            campaign.verify_fixture_payloads(fixture,root)

    def test_equal_bytes_cannot_substitute_a_different_init_or_payload_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fixture=self.fixture(root);init=Path(fixture["program"]["path"])
            for target in (root/"program/other.elf",root/"disk/init.elf"):
                target.write_bytes(init.read_bytes())
                changed=copy.deepcopy(fixture);changed["files"]["/bin/init"]["payload_path"]=str(target)
                with self.assertRaises(AssertionError):
                    campaign.verify_fixture_payloads(changed,root)
            changed=copy.deepcopy(fixture)
            changed["files"]["/vfs/alpha.bin"]=copy.deepcopy(fixture["files"]["/bin/init"])
            with self.assertRaises(AssertionError):
                campaign.verify_fixture_payloads(changed,root)

    def test_payload_identity_drift_and_missing_init_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);fixture=self.fixture(root)
            for field,value in (("size",0),("sha256","0"*64)):
                changed=copy.deepcopy(fixture);changed["files"]["/bin/init"][field]=value
                with self.assertRaises(AssertionError):
                    campaign.verify_fixture_payloads(changed,root)
            changed=copy.deepcopy(fixture);del changed["files"]["/bin/init"]
            with self.assertRaises(AssertionError):
                campaign.verify_fixture_payloads(changed,root)
            target=Path(fixture["files"]["/vfs/alpha.bin"]["payload_path"]);target.write_bytes(b"changed")
            with self.assertRaises(AssertionError):
                campaign.verify_fixture_payloads(fixture,root)


if __name__ == "__main__":
    unittest.main()
