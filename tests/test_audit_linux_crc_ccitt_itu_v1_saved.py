#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Handmade type/event controls only; no original reader, decoder or target."""
import copy
import os
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_linux_crc_ccitt_itu_v1_saved as audit


def byte_row():
    return dict(phase="byte", case=dict(id="fixture/byte", profile="ccitt",
                family="handmade", raw_crc=0, raw_byte=0), hia=0, linux=0)


def bulk_row():
    return dict(phase="bulk", case=dict(id="fixture/bulk", profile="itu_t",
                offset=0, length=1, nbytes=1, raw_crc=audit.MASK),
                hia=65535, linux=65535, before="01", after="01")


def protected_row():
    return dict(case=dict(id="fixture/protected", profile="ccitt", protection="none",
                length=audit.MASK, nbytes=0, raw_crc=audit.MASK),
                wait_status=0, before="01", after="01", result=dict(hia=65535, linux=65535))


def scope():
    return dict(guest_calls=0, default_runtime_integrated=False,
                actual_kernel_caller_integration=False, full_linux_acceptance="HOLD")


def dummy_guard():
    guard = audit.ExecutionAudit.__new__(audit.ExecutionAudit)
    guard.active = True
    guard.phase = "verify"
    guard.stream = None
    guard.events = []
    guard.rejected = []
    guard.process_scope_loads = 0
    guard.cancellation = audit.Cancellation()
    guard.attempts = []
    guard._inherited_environments = []
    guard.decoder_code = None
    guard.execute_child_code = object()
    return guard


class StrictTypes(unittest.TestCase):
    def test_json_duplicates_and_nonfinite_constants_are_rejected(self):
        for raw in ('{"x":0,"x":1}', '{"x":NaN}', '{"x":Infinity}'):
            with self.assertRaises(ValueError):
                audit.strict(raw)

    def test_u64_is_exact_int_and_preserves_all_bits(self):
        self.assertEqual(audit.integer(audit.MASK, "word"), audit.MASK)
        for wrong in (False, True, 0.0, 1.0, "1", -1, audit.MASK + 1):
            with self.assertRaises(ValueError):
                audit.integer(wrong, "word")

    def test_observation_return_types_do_not_accept_numeric_equality(self):
        original = byte_row()
        audit.observation_contract(original)
        for side in ("hia", "linux"):
            for wrong in (False, 0.0):
                changed = copy.deepcopy(original)
                changed[side] = wrong
                self.assertEqual(changed[side], original[side])
                with self.assertRaises(ValueError):
                    audit.observation_contract(changed)
        self.assertEqual(original, byte_row())

    def test_full_width_case_words_and_length_types(self):
        original = bulk_row()
        audit.observation_contract(original)
        self.assertEqual(original["case"]["raw_crc"], audit.MASK)
        for field in ("offset", "length", "nbytes", "raw_crc"):
            for wrong in (False, 0.0):
                changed = copy.deepcopy(original)
                changed["case"][field] = wrong
                with self.assertRaises(ValueError):
                    audit.observation_contract(changed)

    def test_refused_c_none_and_admitted_c_u16_are_distinct(self):
        row = bulk_row()
        row["case"]["nbytes"] = 2
        row["hia"], row["linux"] = audit.MASK - 21, None
        audit.observation_contract(row)
        for wrong in (False, 0, 0.0):
            changed = copy.deepcopy(row)
            changed["linux"] = wrong
            with self.assertRaises(ValueError):
                audit.observation_contract(changed)
        row = bulk_row()
        for wrong in (None, 65536):
            row["linux"] = wrong
            with self.assertRaises(ValueError):
                audit.observation_contract(row)

    def test_protected_wait_and_return_types_are_exact(self):
        row = protected_row()
        audit.protected_contract(row)
        for wrong in (False, 0.0):
            changed = copy.deepcopy(row)
            changed["wait_status"] = wrong
            with self.assertRaises(ValueError):
                audit.protected_contract(changed)
        for side in ("hia", "linux"):
            changed = copy.deepcopy(row)
            changed["result"][side] = 65535.0
            with self.assertRaises(ValueError):
                audit.protected_contract(changed)

    def test_fault_has_no_fabricated_return(self):
        row = protected_row()
        row["case"]["protection"] = "fault"
        row["result"] = None
        audit.protected_contract(row)
        row["result"] = dict(hia=0, linux=None)
        with self.assertRaises(ValueError):
            audit.protected_contract(row)

    def test_scope_boolean_and_integer_contracts_are_separate(self):
        audit.scope_contract(scope())
        for wrong in (False, 0.0):
            value = scope()
            value["guest_calls"] = wrong
            with self.assertRaises(ValueError):
                audit.scope_contract(value)
        for field in ("default_runtime_integrated", "actual_kernel_caller_integration"):
            value = scope()
            value[field] = 0
            with self.assertRaises(ValueError):
                audit.scope_contract(value)

    def test_counts_reject_bool_float_and_missing_fields(self):
        value = dict.fromkeys(audit.COUNT_KEYS, 0)
        audit.counts_contract(value)
        for wrong in (False, 0.0, -1):
            changed = dict(value, hia_byte=wrong)
            with self.assertRaises(ValueError):
                audit.counts_contract(changed)
        value.pop("hia_control")
        with self.assertRaises(ValueError):
            audit.counts_contract(value)

    def test_identity_bytes_and_modes_are_exact_integers(self):
        value = dict(bytes=0, sha256="0" * 64, mode=0o644)
        audit.identity_contract(value, path=False, mode=True)
        for field in ("bytes", "mode"):
            for wrong in (False, 0.0):
                changed = dict(value)
                changed[field] = wrong
                with self.assertRaises(ValueError):
                    audit.identity_contract(changed, path=False, mode=True)


class AuditEventShapes(unittest.TestCase):
    def test_signal_during_terminal_write_persists_failure_before_return(self):
        cancellation = audit.Cancellation()
        writes = []
        def writer(path, value):
            writes.append(copy.deepcopy(value))
            if len(writes) == 1:
                cancellation.handle(audit.signal.SIGTERM, None)
        result = dict(status="PASS")
        audit.finalize_result(Path("unused-handmade-fixture"), result, cancellation, writer)
        self.assertEqual([r["status"] for r in writes], ["PASS", "FAIL"])
        self.assertEqual(result, writes[-1])
        self.assertEqual(len(writes[-1]["cancellation_signals"]), 1)
        self.assertTrue(cancellation.sealed)
        cancellation.handle(audit.signal.SIGINT, None)
        self.assertEqual(result["cancellation_signals"], cancellation.received)

    def test_recorded_cancellation_preserves_bounded_child_cleanup(self):
        guard = dummy_guard()
        events = []
        class FakeProcess:
            pid = 123
            def poll(self):
                return None
            def kill(self):
                events.append("kill")
            def wait(self, timeout):
                events.append(("wait", timeout))
                return -9
        guard.processes = [FakeProcess()]
        guard.cleanup = []
        guard.original_popen = audit.subprocess.Popen
        guard.cancellation.handle(audit.signal.SIGTERM, None)
        with self.assertRaises(audit.AuditCancelled):
            guard.cancellation.check()
        guard.__exit__(audit.AuditCancelled, audit.AuditCancelled("fixture"), None)
        self.assertEqual(events, ["kill", ("wait", 10)])
        self.assertEqual(guard.cleanup[0]["exit"], -9)
        self.assertTrue(guard.cleanup[0]["killed"])
        self.assertFalse(guard.completed)
        self.assertFalse(guard.active)

    def test_compiler_target_and_direct_spawn_events_are_rejected_without_execution(self):
        for event, arguments in (
            ("subprocess.Popen", ("/usr/bin/gcc", ["/usr/bin/gcc"], None, None)),
            ("ctypes.dlopen", ("/fixture/subject.so",)),
            ("ctypes.dlsym", (None, "target")),
            ("os.system", ("fixture",)),
            ("os.fork", ()),
            ("os.posix_spawn", ("/fixture/tool", ["/fixture/tool"], {})),
        ):
            guard = dummy_guard()
            with self.assertRaises(audit.ExecutionDenied):
                guard.audit(event, arguments)
            self.assertEqual(len(guard.rejected), 1)
            self.assertEqual(guard.process_scope_loads, 0)

    def test_posix_spawn_is_one_lower_event_not_a_second_popen(self):
        guard = dummy_guard()
        argv = ["/fixture/objdump"] + [str(i) for i in range(12)]
        key = (4096, 1, "0" * 64)
        guard.decoder_event = lambda executable, arguments: (list(arguments), key)
        guard.inside = lambda code: True
        guard.allowed_text = {key:["correct"]}
        guard.audit("subprocess.Popen", (argv[0], argv, None, None))
        guard.audit("os.posix_spawn", (argv[0], argv, dict(os.environ)))
        self.assertEqual(len(guard.attempts), 1)
        self.assertEqual(guard.attempts[0]["lower_posix_spawn_events"], 1)
        self.assertFalse(guard.events[-1]["counted_as_new_process"])
        self.assertEqual(guard.events[-1]["environment_form"], "matching-mapping")
        with self.assertRaises(audit.ExecutionDenied):
            guard.audit("os.posix_spawn", (argv[0], argv, dict(os.environ)))

    def test_posix_spawn_none_inherits_the_validated_popen_environment(self):
        guard = dummy_guard()
        argv = ["/fixture/objdump"] + [str(i) for i in range(12)]
        key = (4096, 1, "0" * 64)
        guard.decoder_event = lambda executable, arguments: (list(arguments), key)
        guard.inside = lambda code: True
        guard.allowed_text = {key:["correct"]}
        guard.audit("subprocess.Popen", (argv[0], argv, None, None))
        guard.audit("os.posix_spawn", (argv[0], argv, None))
        self.assertEqual(len(guard.attempts), 1)
        self.assertEqual(guard.attempts[0]["lower_posix_spawn_events"], 1)
        self.assertEqual(guard.events[-1]["environment_form"], "inherit-none")
        self.assertFalse(guard.events[-1]["counted_as_new_process"])
        self.assertTrue(all("environment" not in event for event in guard.events))

    def test_posix_spawn_rejects_environment_changes_and_explicit_popen_env(self):
        for change in ("lower-mapping", "inherited-snapshot", "popen-environment"):
            guard = dummy_guard()
            argv = ["/fixture/objdump"] + [str(i) for i in range(12)]
            key = (4096, 1, "0" * 64)
            guard.decoder_event = lambda executable, arguments: (list(arguments), key)
            guard.inside = lambda code: True
            guard.allowed_text = {key:["correct"]}
            if change == "popen-environment":
                with self.assertRaises(audit.ExecutionDenied):
                    guard.audit("subprocess.Popen", (argv[0], argv, None, dict(os.environ)))
                continue
            guard.audit("subprocess.Popen", (argv[0], argv, None, None))
            environment = None
            if change == "lower-mapping":
                environment = dict(os.environ)
                environment["HEPTAKERNEL_AUDIT_HANDMADE_TEST"] = "changed"
                guard._inherited_environments[0].pop("HEPTAKERNEL_AUDIT_HANDMADE_TEST", None)
            else:
                guard._inherited_environments[0]["HEPTAKERNEL_AUDIT_HANDMADE_TEST"] = object()
            with self.assertRaises(audit.ExecutionDenied):
                guard.audit("os.posix_spawn", (argv[0], argv, environment))


if __name__ == "__main__":
    unittest.main()
