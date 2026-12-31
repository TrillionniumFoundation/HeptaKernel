#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent synthetic continuation contracts; authored SOURCE ONLY.

Hand observations and mocked files exercise pure saved-data checks and error
accounting. They are never native evidence. No real host gate, allocator,
library, process, compiler, decoder or target is called. The frozen host
contract is imported only for its hand fixture constructors, not its suite.
"""
from contextlib import ExitStack, nullcontext
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import test_x86_vfs_poll_zero_v1_dispatch_context_native as subject
import run_x86_vfs_poll_zero_dispatch_context_native_v1 as outer
import test_x86_vfs_poll_zero_v1_host_stack_gate as hand

DRIVER_BLOB = "fafdbad4d5579f9e97426e95236242f454569d9a"
OUTER_BLOB = "08794a52d0664c2dfdbaab1a388ae0222a9033ba"
PURE_BOUND = outer.bound
SUPPORT = Path("/hand/support")
MANIFEST = SUPPORT / "manifest.json"
CONTROLLER = SUPPORT / "tools/run_x86_vfs_poll_zero_dispatch_context_native_v1.py"
OUTPUT = Path("/hand/output")
ADMISSION = Path("/hand/evidence/admission.json")
PREFLIGHT = Path("/hand/evidence/preflight.json")
FAILED = Path("/hand/old-fail/report.json")
PYTHON = "/hand/python"
ENTRY = "native_linux_vfs_dispatch"
GOOD_COUNTS = dict(hia_calls=86, original_c_calls=0, candidate_calls=85,
    nonpoll_calls=57, poll_calls=28, original_router_control_calls=1,
    complete_owners_observed=258, gate_api_attempts=86, machine_gate_attempts=86,
    machine_gate_returns=86, unknown_target_entries=0, unknown_target_returns=0)

class Book:
    """In-memory ordinary-file stand-in; no filesystem path is opened."""
    def __init__(self):
        self.raw = {}
        self.saves = []
    def put(self, path, value):
        self.raw[str(path)] = (json.dumps(value, sort_keys=True) + "\n").encode()
    def ident(self, path):
        raw = self.raw[str(path)]
        return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
            mode=0o644, git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
    def read(self, path):
        return self.raw[str(path)], self.ident(path)
    def bound(self, path, pin):
        raw, actual = self.read(path)
        for key in ("bytes", "sha256", "mode", "git_blob"):
            if key in pin and not outer.equal(actual[key], pin[key]):
                raise ValueError("hand file identity differs")
        return raw, actual
    def check(self, pin):
        if not outer.equal(self.ident(pin["path"]), pin):
            raise ValueError("hand complete file identity differs")
    def save(self, path, value):
        self.saves.append((str(path), deepcopy(value)))
        self.put(path, value)

def library_fixture(book):
    for name in ("candidate", "original"):
        book.raw["/hand/" + name + ".so"] = (name + "-hand-image").encode()
    receipts = {
        "candidate": {"text_base":0x400000, "binding":{"text_bytes":8192}},
        "original": {"text_base":0x410000, "binding":{"text_bytes":8192}}}
    metadata = {name: {"file":book.ident("/hand/" + name + ".so")} for name in receipts}
    return receipts, metadata

def entry_fixture(book, *, variant="candidate"):
    libraries, metadata = library_fixture(book)
    before = {"roots":[{"description":{"base":low, "bytes":high-low}}
                        for low, high in hand.OWNERS[:3]]}
    receipt = hand.fixture(required=90640 if variant=="candidate" else 89824)
    target = 0x400100 if variant=="candidate" else 0x410100
    if variant == "original":
        receipt["target_address"] = target
        hand.hand_trace(receipt, target=target)
        mapping = hand.mapping(0x410000, 0x412000, "r-xp", inode=89,
            path="/memfd:heptakernel-poll0-dispatch (deleted)")
        receipt["target_mapping"] = {"before":mapping, "after":deepcopy(mapping)}
        receipt["code"] = hand.code_record(dict(target_address=target,
            trace_address=hand.TRACE+64, expected_tid=hand.TID, low=hand.LOW,
            high=hand.HIGH, required_bytes=89824))
    row = {"index":0, "spec":{"variant":variant},
           "hia":{"argv":list(hand.ARGV), "before":before, "value":0}}
    saved = {"index":0, "variant":variant, "receipt":receipt}
    return saved, row, libraries, metadata

def python_elf(raw):
    if raw not in (b"candidate-hand-image", b"original-hand-image"):
        raise ValueError("unknown hand ELF data")
    return {"symbols":{ENTRY:{"value":0x1100}}, "sections":{".text":{"address":0x1000}}}

class PureContinuationContracts(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.book = Book()
        self.book.put(ADMISSION, {"status":"ADMITTED_CONTEXT"})
        self.book.put(PREFLIGHT, {"status":"HOST_GATE_PREFLIGHT_PASS"})
        self.book.put(FAILED, {"status":"FAIL", "error":"ValueError('Stack policy exceeded')"})
        self.boundary = SimpleNamespace(active=True, outer_schema=outer.SCHEMA,
            permit_host_load=lambda path:nullcontext(),
            verify_saved_report=Mock(side_effect=AssertionError("unexpected outer verification")))
        self.config = dict(source_manifest=str(MANIFEST), controller=str(CONTROLLER),
                           host_preflight=str(PREFLIGHT))
        for name, value in (("ROOT", SUPPORT), ("BOUNDARY", self.boundary), ("CONFIG", self.config)):
            self.stack.enter_context(patch.object(subject, name, value))
        self.stack.enter_context(patch.object(subject.sys, "executable", PYTHON))
        self.stack.enter_context(patch.object(Path, "resolve", lambda path, *a, **k:path))
        self.stack.enter_context(patch.object(Path, "read_bytes", lambda path:self.book.raw[str(path)]))
        self.stack.enter_context(patch.object(Path, "exists", lambda path:str(path) in self.book.raw))
        self.stack.enter_context(patch.object(Path, "mkdir", lambda *a, **k:None))
        self.stack.enter_context(patch.object(Path, "open", side_effect=AssertionError("real file open")))
        for obj, names in (
            (subject.host, ("invoke","preflight")),
            (subject.C, ("CDLL","CFUNCTYPE","string_at","memmove","cast")),
            (subject.adapter, ("Buffers",)),
            (subject.transport, ("Allocation","Buffers","SealedLibrary")),
            (subject.subprocess, ("Popen",)),
            (subject.native.stack, ("decode",)),
            (subject, ("LinkedLibrary","worker_process")),
            (subject.os, ("open","system","fork","posix_spawn","posix_spawnp"))):
            for name in names:
                self.stack.enter_context(patch.object(obj, name,
                    side_effect=AssertionError("forbidden native/process boundary: " + name)))
        self.stack.enter_context(patch.object(subject.native, "trusted_decoder",
            side_effect=AssertionError("no decoder discovery")))
        self.stack.enter_context(patch.object(subject, "elf", python_elf))
        self.stack.enter_context(patch.object(subject, "identity", self.book.ident))
        self.stack.enter_context(patch.object(subject, "save", self.book.save))
        self.stack.enter_context(patch.object(subject.transport, "check_identity", self.book.check))
        self.stack.enter_context(patch.object(subject.context, "bound_read", self.book.read))
        self.stack.enter_context(patch.object(outer, "read", self.book.read))
        self.stack.enter_context(patch.object(outer, "bound", self.book.bound))
        self.stack.enter_context(patch.object(subject.audit, "deny_subject_execution", lambda label:None))

    def test_01_saved_entry_binds_six_words_full_owners_target_and_margin(self):
        for variant, bound, target in (("candidate",90640,0x400100),("original",89824,0x410100)):
            saved,row,libraries,metadata = entry_fixture(self.book,variant=variant)
            checked = subject.verify_host_row(saved,row,libraries,metadata)
            self.assertEqual(checked["required_bytes"],bound)
            self.assertEqual(saved["receipt"]["target_address"],target)
            self.assertEqual(subject.full_spans(row["hia"]["before"],libraries),hand.OWNERS)
            self.assertEqual(checked["value"],0)

    def test_02_cross_row_binding_rejects_arg_owner_variant_and_result_changes(self):
        saved,row,libraries,metadata = entry_fixture(self.book)
        for path,value in ((("hia","argv",3),4193),(("hia","value"),1),(("index",),1),
                           (("spec","variant"),"original"),
                           (("hia","before","roots",0,"description","bytes"),353)):
            changed=deepcopy(row);hand.changed(changed,path,value)
            with self.assertRaises(ValueError):
                subject.verify_host_row(saved,changed,libraries,metadata)
        altered=deepcopy(libraries);altered["candidate"]["text_base"]+=16
        with self.assertRaises(ValueError):
            subject.verify_host_row(saved,row,altered,metadata)

    def test_03_host_control_all_sixteen_mutations_are_saved_data_rejections(self):
        saved,row,libraries,metadata=entry_fixture(self.book)
        rows=[deepcopy(row) for _ in range(86)]
        gates=[deepcopy(saved) for _ in range(86)]
        original=deepcopy(gates)
        controls=subject.host_controls(rows,gates,libraries,metadata)
        self.assertEqual([x["control"] for x in controls],[
            "missing-entry-marker","unknown-entry","missing-return","missing-gate-attempt",
            "missing-gate-return","changed-entry-rsp","changed-machine-tid",
            "changed-required-margin","changed-target","changed-result","changed-code-page",
            "missing-seals","writable-executable","missing-cleanup","wrong-row-index","wrong-router-variant"])
        self.assertTrue(all(x["rejected"] is True and x["row_index"]==0 for x in controls))
        self.assertEqual(gates,original)
        with self.assertRaises(ValueError):
            subject.host_controls(rows[:-1],gates,libraries,metadata)

    def test_04_gate_facts_never_coerce_unknown_or_numeric_aliases(self):
        names=("gate_attempted","gate_returned","target_entered","target_returned")
        for raw in (None,[],{},dict.fromkeys(names,1),dict.fromkeys(names,0.0)):
            self.assertEqual(subject.gate_facts(raw),dict.fromkeys(names,None))
        self.assertEqual(subject.gate_facts(dict.fromkeys(names,False)),dict.fromkeys(names,False))
        counts={key:0 for key in subject.GATE_COUNT_KEYS+("hia_attempts","hia_returns")}
        subject.add_gate_facts(counts,dict(gate_attempted=True,gate_returned=True,
            target_entered=False,target_returned=False))
        self.assertEqual((counts["machine_gate_attempts"],counts["machine_gate_returns"],
                          counts["hia_attempts"],counts["hia_returns"]),(1,1,0,0))
        subject.add_gate_facts(counts,dict.fromkeys(names,None))
        self.assertEqual((counts["unknown_target_entries"],counts["unknown_target_returns"]),(1,1))

    def invoke_hand(self, *, error=None, receipt=None):
        saved,row,libraries,metadata=entry_fixture(self.book)
        chosen=saved["receipt"] if receipt is None else receipt
        before=row["hia"]["before"]
        buffers=SimpleNamespace(arguments=lambda:list(hand.ARGV),memory=lambda:deepcopy(before))
        binding={"hand":"complete-loaded-binding"}
        function=object()
        library=SimpleNamespace(functions={ENTRY:function},check=lambda:deepcopy(binding))
        counts={key:0 for key in subject.GATE_COUNT_KEYS+("hia_attempts","hia_returns")}
        streams=[io.StringIO() for _ in range(3)]
        with patch.object(subject.C,"cast",return_value=SimpleNamespace(value=hand.TARGET)), \
             patch.object(subject.adapter,"verify_function",lambda item:None), \
             patch.object(subject.host,"invoke",side_effect=error,return_value=chosen) as call:
            caught=None;result=None
            try:
                result=subject.invoke(0,library,buffers,*streams,counts,libraries,"candidate")
            except BaseException as failure:
                caught=failure
        return result,caught,counts,streams,call

    def test_05_mocked_entry_journals_api_before_separate_target_records(self):
        result,error,counts,streams,call=self.invoke_hand()
        self.assertIsNone(error)
        call.assert_called_once_with(hand.TARGET,hand.ARGV,hand.OWNERS,90640)
        self.assertEqual(result["value"],0)
        self.assertEqual((counts["gate_api_attempts"],counts["hia_attempts"],counts["hia_returns"]),(1,1,1))
        api=[json.loads(x) for x in streams[2].getvalue().splitlines()]
        target=[json.loads(x) for x in streams[0].getvalue().splitlines()]
        self.assertEqual([x["event"] for x in api],["host-gate-api-attempt","host-gate-api-outcome"])
        self.assertNotIn("target_entered",api[0])
        self.assertEqual([x["event"] for x in target],["attempt","return"])
        self.assertEqual(target[0]["argv"],hand.ARGV)
        self.assertEqual(target[1]["value"],0)

    def test_06_mocked_refusal_unknown_and_cancellation_keep_observed_facts(self):
        cases=[
            (subject.host.GateRefusal("hand refusal",dict(status="REFUSED",
                gate_attempted=True,gate_returned=True,target_entered=False,target_returned=False)),
             (0,0,0,0)),
            (RuntimeError("hand unknown without receipt"),(0,0,1,1)),
            (KeyboardInterrupt("hand cancellation without receipt"),(0,0,1,1))]
        for failure,expected_counts in cases:
            result,error,counts,streams,call=self.invoke_hand(error=failure)
            self.assertIs(error,failure)
            self.assertIsNone(result)
            self.assertEqual(tuple(counts[x] for x in
                ("hia_attempts","hia_returns","unknown_target_entries","unknown_target_returns")),expected_counts)
            self.assertEqual(streams[0].getvalue(),"")
            self.assertEqual(len(streams[1].getvalue().splitlines()),1)
            self.assertEqual(len(streams[2].getvalue().splitlines()),2)

    def test_07_verification_failure_does_not_erase_prior_entry_facts(self):
        receipt=hand.fixture()
        receipt["trace"]["words"]["actual_tid"]=0
        result,error,counts,streams,call=self.invoke_hand(receipt=receipt)
        self.assertIsInstance(error,ValueError)
        self.assertEqual((counts["hia_attempts"],counts["hia_returns"]),(1,1))
        self.assertEqual(streams[0].getvalue(),"")
        self.assertEqual(len(streams[1].getvalue().splitlines()),1)

    def test_08_original_failed_build_is_returned_unchanged(self):
        failed={"status":"FAIL","error":"ValueError('Stack policy exceeded')",
                "output":str(FAILED.parent),"hand-original-identity":"retained"}
        with patch.object(subject.context,"verify_admission",return_value=failed):
            self.assertIs(subject.verify_build(ADMISSION),failed)
        self.assertEqual(failed["status"],"FAIL")
        for changed in (dict(failed,status="COMPILED"),dict(failed,error="other")):
            with patch.object(subject.context,"verify_admission",return_value=changed):
                with self.assertRaises(ValueError):subject.verify_build(ADMISSION)

    def test_09_preflight_must_be_separate_saved_pass(self):
        good={"status":"HOST_GATE_PREFLIGHT_PASS","hand-report":"full"}
        with patch.object(subject.host,"verify_preflight",return_value=good) as verify:
            self.assertIs(subject.verify_host_preflight(PREFLIGHT),good)
            verify.assert_called_once_with(PREFLIGHT)
        for bad in ({"status":"PASS"},{"status":"HOST_GATE_PREFLIGHT_FAIL"},{}):
            with patch.object(subject.host,"verify_preflight",return_value=bad):
                with self.assertRaises((ValueError,KeyError)):
                    subject.verify_host_preflight(PREFLIGHT)
        with self.assertRaises(ValueError):subject.verify_host_preflight(None)

    def worker_fixture(self):
        output=OUTPUT/"worker"
        argv=[PYTHON,"-I","-S","-B",str(CONTROLLER),"--mode","acquire",
            "--support-root",str(SUPPORT),"--source-manifest",str(MANIFEST),
            "--admission-report",str(ADMISSION),"--host-preflight",str(PREFLIGHT),
            "--output",str(output/"observed")]
        result_path=output/"observed/result/report.json"
        self.book.put(result_path,{"status":"PASS","hand":"acquisition"})
        self.book.raw[str(output/"stderr")]=b""
        self.book.put(output/"stdout",dict(schema=outer.SCHEMA,status="PASS",mode="acquire",
            result_report=str(result_path),report=str(output/"observed/report.json")))
        row=dict(argv=argv,cwd=str(SUPPORT),
            environment={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(output)},
            timeout_seconds=900,start_new_session=True,stdin="DEVNULL",started=True,
            popen_attempted=True,pid=1234,exit=0,terminal_observed=True,process_group_stopped=True,
            error=None,cleanup_events=[{"attempt":1,"stopped":True,"error":None}],
            signal_events=[],pending_signals_at_cutoff=[],capture_errors=[],
            status="PASS",report_path=str(result_path),elapsed_ns=123456,
            stdout=self.book.ident(output/"stdout"),stderr=self.book.ident(output/"stderr"))
        self.book.put(output/"process.json",row)
        self.boundary.verify_saved_report=Mock(return_value={"result_report":self.book.ident(result_path)})
        return output,row

    def test_10_worker_exact_argv_environment_and_terminal_receipt(self):
        output,row=self.worker_fixture()
        self.assertEqual(subject.worker_argv(output,ADMISSION),row["argv"])
        subject.verify_worker(row,output,ADMISSION)
        self.boundary.verify_saved_report.assert_called_once_with(
            output/"observed/report.json",expected_mode="acquire")
        for field,value in (("pid",True),("elapsed_ns",1.0),("exit",False),("exit",1),
                            ("terminal_observed",False),("process_group_stopped",False),
                            ("popen_attempted",False),("status","RUNNING"),
                            ("pending_signals_at_cutoff",[2]),("capture_errors",[{}])):
            bad=deepcopy(row);bad[field]=value
            self.book.put(output/"process.json",bad)
            with self.assertRaises(ValueError):subject.verify_worker(bad,output,ADMISSION)

    def test_11_worker_rejects_wrong_flags_paths_environment_and_outer_identity(self):
        output,row=self.worker_fixture()
        for path,value in ((("argv",2),"-B"),(("argv",0),"/hand/other-python"),
                           (("cwd",),"/hand/other"),(("environment","LANG"),"en_US.UTF-8"),
                           (("report_path",),str(output/"other/report.json"))):
            bad=deepcopy(row);hand.changed(bad,path,value)
            with self.assertRaises(ValueError):subject.verify_worker(bad,output,ADMISSION)
        self.boundary.verify_saved_report.return_value={"result_report":{"path":"/wrong"}}
        with self.assertRaises(ValueError):subject.verify_worker(row,output,ADMISSION)

    def test_12_worker_stdout_and_stderr_are_exact_saved_bytes(self):
        output,row=self.worker_fixture()
        self.book.raw[str(output/"stderr")]=b"unexpected\n"
        row["stderr"]=self.book.ident(output/"stderr")
        self.book.put(output/"process.json",row)
        with self.assertRaises(ValueError):subject.verify_worker(row,output,ADMISSION)
        output,row=self.worker_fixture()
        self.book.put(output/"stdout",dict(schema=outer.SCHEMA,status="PASS",mode="run",
            result_report=row["report_path"],report=str(output/"observed/report.json")))
        row["stdout"]=self.book.ident(output/"stdout")
        self.book.put(output/"process.json",row)
        with self.assertRaises(ValueError):subject.verify_worker(row,output,ADMISSION)

    def campaign_mocks(self, *, verified=False, worker_failure=None, controls_failure=None):
        stack=ExitStack();self.addCleanup(stack.close)
        frozen={"hand/source":dict(path="/hand/source",bytes=1,sha256="00"*32)}
        failed={"status":"FAIL","error":"ValueError('Stack policy exceeded')","output":str(FAILED.parent)}
        stack.enter_context(patch.object(subject,"verify_build",return_value=failed))
        stack.enter_context(patch.object(subject,"verify_host_preflight",return_value={"status":"HOST_GATE_PREFLIGHT_PASS"}))
        stack.enter_context(patch.object(subject,"inputs",return_value=frozen))
        stack.enter_context(patch.object(subject,"snapshot",lambda *args:None))
        stack.enter_context(patch.object(subject,"runtime_identity",return_value={"hand-runtime":1}))
        stack.enter_context(patch.object(subject,"artifacts",return_value={"hand-artifacts":1}))
        stack.enter_context(patch.object(subject,"verify_sources",lambda *args:None))
        def worker(path,admission):
            latest=self.book.saves[-1][1]
            self.assertEqual(latest["acquisition_outcome"],"UNKNOWN_PENDING_WORKER_OBSERVATION")
            self.assertTrue(all(latest[key] is None for key in subject.COUNT_KEYS+subject.GATE_COUNT_KEYS))
            self.assertIsNone(latest["subject_library_loads"])
            self.assertIsNone(latest["host_library_load_attempts"])
            self.book.put(path/"process.json",{"status":"FAIL" if worker_failure else "PASS","hand-worker":1})
            self.book.put(path/"observed/report.json",{"status":"FAIL" if worker_failure else "PASS","hand-outer":1})
            self.book.put(path/"observed/result/report.json",{"status":"FAIL" if worker_failure else "PASS","hand-acquisition":1})
            if worker_failure:raise worker_failure
        stack.enter_context(patch.object(subject,"worker_process",worker))
        observed=dict(GOOD_COUNTS,library_loads=2,host_load_attempts={"attempts":86},
                      libraries={"candidate":{},"original":{}})
        acquired=(observed,{"libraries":{}},[],{})
        verification=stack.enter_context(patch.object(subject,"verify_acquisition",
            return_value=acquired,side_effect=None if verified else ValueError("hand incomplete acquisition")))
        def controls(rows,bindings):
            latest=self.book.saves[-1][1]
            self.assertEqual(latest["acquisition_outcome"],"VERIFIED_ACTUAL_OBSERVATIONS")
            self.assertEqual({key:latest[key] for key in GOOD_COUNTS},GOOD_COUNTS)
            if controls_failure:raise controls_failure
            raise AssertionError("this contract intentionally stops before writing controls")
        stack.enter_context(patch.object(subject,"damaged_checks",controls))
        return failed,verification

    def test_13_worker_failure_keeps_counts_unknown_and_raw_failure_identities(self):
        original=self.book.raw[str(FAILED)]
        failure=RuntimeError("hand launched worker has no verified terminal acquisition")
        failed,verification=self.campaign_mocks(worker_failure=failure)
        with self.assertRaises(RuntimeError) as caught:
            subject.campaign(OUTPUT,ADMISSION,PREFLIGHT)
        self.assertIs(caught.exception,failure)
        report=json.loads(self.book.raw[str(OUTPUT/"report.json")])
        self.assertEqual(report["status"],"FAIL")
        self.assertEqual(report["acquisition_outcome"],"UNKNOWN_PENDING_WORKER_OBSERVATION")
        self.assertTrue(all(report[key] is None for key in subject.COUNT_KEYS+subject.GATE_COUNT_KEYS))
        self.assertEqual(set(report["raw_worker_evidence"]),{"process","outer","acquisition"})
        for identity in report["raw_worker_evidence"].values():self.book.check(identity)
        self.assertEqual(report["raw_worker_capture_errors"],[])
        self.assertEqual(self.book.raw[str(FAILED)],original)
        self.assertEqual(failed["status"],"FAIL")
        verification.assert_not_called()

    def test_14_unverified_acquisition_never_becomes_zero_or_verified_counts(self):
        self.campaign_mocks()
        with self.assertRaises(ValueError):
            subject.campaign(OUTPUT,ADMISSION,PREFLIGHT)
        report=json.loads(self.book.raw[str(OUTPUT/"report.json")])
        self.assertIsNone(report["hia_calls"])
        self.assertIsNone(report["subject_library_loads"])
        self.assertEqual(report["acquisition_outcome"],"UNKNOWN_PENDING_WORKER_OBSERVATION")

    def test_15_late_control_failure_retains_verified_actual_counts_first(self):
        failure=RuntimeError("hand saved control rejected after complete verification")
        self.campaign_mocks(verified=True,controls_failure=failure)
        with self.assertRaises(RuntimeError) as caught:
            subject.campaign(OUTPUT,ADMISSION,PREFLIGHT)
        self.assertIs(caught.exception,failure)
        report=json.loads(self.book.raw[str(OUTPUT/"report.json")])
        self.assertEqual(report["status"],"FAIL")
        self.assertEqual(report["acquisition_outcome"],"VERIFIED_ACTUAL_OBSERVATIONS")
        self.assertEqual({key:report[key] for key in GOOD_COUNTS},GOOD_COUNTS)
        self.assertEqual((report["subject_library_loads"],report["host_library_load_attempts"]),(2,86))
        self.assertEqual(set(report["raw_worker_evidence"]),{"process","outer","acquisition"})

    def test_16_original_122_sources_plus_exact_eleven_support_paths(self):
        prior=[subject.context.FROZEN_ROOT/f"hand-frozen-{index}.py" for index in range(122)]
        with patch.object(subject.base,"source_paths",return_value=prior):
            paths=subject.source_paths()
            self.assertEqual(len(paths),133)
            self.assertEqual(set(paths),set(prior)|{SUPPORT/name for name in subject.SUPPORT_NAMES})
            self.assertEqual(subject.SUPPORT_NAMES,outer.SUPPORT_NAMES)
            for path in paths:self.book.raw[str(path)]=b"hand source\n"
            inputs=subject.inputs()
        self.assertEqual(sum(name.startswith("frozen/") for name in inputs),122)
        self.assertEqual(sum(name.startswith("support/") for name in inputs),11)

    def replay_mocks(self, *, decoder_attempts=0, rejected_attempts=0):
        stack=ExitStack();self.addCleanup(stack.close)
        campaign=Path("/hand/previous-campaign/report.json")
        admission={"libraries":{"candidate":{"file":{"path":"/hand/candidate.so"}},
                                "original":{"file":{"path":"/hand/original.so"}}}}
        self.book.put(ADMISSION,admission)
        self.book.put(campaign,{"context_admission":self.book.ident(ADMISSION)})
        audit_row=dict(scope_completed=True,active=False,
                       static_decoder_subprocess_attempts=decoder_attempts,
                       rejected_attempts=rejected_attempts)
        class HandAudit:
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def receipt(self):return deepcopy(audit_row)
        def prepare(*args,**kwargs):
            self.assertEqual(args[0],{"candidate":"/hand/candidate.so","original":"/hand/original.so"})
            self.book.raw[str(kwargs["event_path"])]=b"hand empty audit\n"
            return HandAudit()
        stack.enter_context(patch.object(subject.audit,"ReplayAudit",side_effect=prepare))
        stack.enter_context(patch.object(subject.native,"trusted_decoder",return_value="/hand/saved-decoder"))
        verified=stack.enter_context(patch.object(subject,"verify_report",return_value={"hia_calls":86}))
        return campaign,verified

    def test_17_saved_replay_preserves86_observations_with_no_new_operation(self):
        campaign,verify=self.replay_mocks()
        result=subject.saved_replay(OUTPUT,campaign)
        self.assertEqual(result["status"],"PASS")
        self.assertEqual((result["replayed_hia_calls"],result["host_gate_observations_replayed"]),(86,86))
        for field in ("new_targets","new_compilers","new_subject_library_loads","new_prelink_calls",
                      "guest_executions","new_machine_gate_calls","new_host_helper_calls"):
            self.assertIs(type(result[field]),int);self.assertEqual(result[field],0)
        verify.assert_called_once_with(campaign)
        subject.host.invoke.assert_not_called()
        subject.native.stack.decode.assert_not_called()
        subject.subprocess.Popen.assert_not_called()

    def test_18_saved_replay_rejects_decoder_attempt_or_rejected_operation(self):
        for decoder,rejected in ((1,0),(0,1),(False,0)):
            with self.subTest(decoder=decoder,rejected=rejected):
                campaign,verify=self.replay_mocks(decoder_attempts=decoder,rejected_attempts=rejected)
                with self.assertRaises(ValueError):subject.saved_replay(OUTPUT,campaign)
                self.assertEqual(json.loads(self.book.raw[str(OUTPUT/"report.json")])["status"],"FAIL")

    def outer_fixture(self, mode="plan"):
        self.book.raw[str(CONTROLLER)]=b"hand controller\n"
        self.book.raw[str(MANIFEST)]=b"hand manifest\n"
        self.book.raw[PYTHON]=b"hand interpreter\n"
        roles={}
        if mode in ("run","acquire"):
            roles={"admission_report":self.book.ident(ADMISSION),
                   "host_preflight":self.book.ident(PREFLIGHT)}
        elif mode=="replay":
            campaign=Path("/hand/campaign/report.json")
            self.book.put(campaign,{"context_admission":self.book.ident(ADMISSION),
                                   "host_preflight":self.book.ident(PREFLIGHT)})
            roles={"campaign_report":self.book.ident(campaign),
                   "admission_report":self.book.ident(ADMISSION),
                   "host_preflight":self.book.ident(PREFLIGHT)}
        argv=[str(CONTROLLER),"--mode",mode,"--support-root",str(SUPPORT),
              "--source-manifest",str(MANIFEST)]
        if mode in ("run","acquire"):
            argv+=["--admission-report",str(ADMISSION),"--host-preflight",str(PREFLIGHT)]
        elif mode=="replay":argv+=["--campaign-report","/hand/campaign/report.json"]
        argv+=["--output",str(OUTPUT)]
        result={"status":"PLAN_ONLY" if mode=="plan" else
                        "HOST_GATE_PREFLIGHT_PASS" if mode=="host-preflight" else "PASS"}
        if mode=="acquire":
            result["libraries"]={name:{"sealed_path":"/proc/self/fd/"+str(fd)}
                for name,fd in (("candidate",21),("original",22))}
        self.book.put(OUTPUT/"result/report.json",result)
        rows=[dict(index=0,event="ctypes.dlopen",classification="system-handle",
                   allowed=True,phase="startup",path=None)]
        if mode=="acquire":
            for fd in (21,22):
                rows.append(dict(index=len(rows),event="ctypes.dlopen",
                    classification="subject-load",allowed=True,phase="subject",
                    path="/proc/self/fd/"+str(fd)))
        if mode in ("acquire","host-preflight"):
            for _ in range(86 if mode=="acquire" else 1):
                rows.append(dict(index=len(rows),event="ctypes.dlopen",classification="host-load",
                    allowed=True,phase="host",path="/usr/lib/x86_64-linux-gnu/libc.so.6"))
        if mode=="run":
            worker=OUTPUT/"result/worker"
            child=[PYTHON,"-I","-S","-B",str(CONTROLLER),"--mode","acquire",
                "--support-root",str(SUPPORT),"--source-manifest",str(MANIFEST),
                "--admission-report",str(ADMISSION),"--host-preflight",str(PREFLIGHT),
                "--output",str(worker/"observed")]
            rows.append(dict(index=len(rows),event="subprocess.Popen",classification="worker",
                allowed=True,phase="worker",executable=PYTHON,argv=child,cwd=str(SUPPORT),
                environment={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(worker)}))
        self.book.raw[str(OUTPUT/"execution-events.jsonl")]=b"".join(
            (json.dumps(row,sort_keys=True)+"\n").encode() for row in rows)
        counts=dict(system_handle_loads=1,subject_library_load_attempts=2 if mode=="acquire" else 0,
            host_library_load_attempts=86 if mode=="acquire" else 1 if mode=="host-preflight" else 0,
            subprocess_attempts=1 if mode=="run" else 0,rejected_attempts=0)
        frozen={str(CONTROLLER):self.book.ident(CONTROLLER),str(MANIFEST):self.book.ident(MANIFEST)}
        failed={"tools":{"external":{"python":self.book.ident(PYTHON)}}}
        self.stack.enter_context(patch.object(outer,"freeze_all",
            return_value=(failed,{"hand":"manifest"},self.book.ident(MANIFEST),frozen)))
        report=dict(schema=outer.SCHEMA,status="PASS",mode=mode,output=str(OUTPUT),exit=0,pid=2468,
            original_build_status="FAIL",new_kernel_image=False,default_runtime_adopted=False,
            finalization_errors=[],support_root=str(SUPPORT),argv=argv,
            source_manifest=self.book.ident(MANIFEST),signals=[],pending_signals_at_cutoff=[],
            operation_inputs=roles,frozen_inputs_before=deepcopy(frozen),frozen_inputs_after=deepcopy(frozen),
            controller=self.book.ident(CONTROLLER),python=self.book.ident(PYTHON),
            original_source_inputs=122,support_source_inputs=11,declared_original_artifacts=1002,
            imported_local_files=[str(CONTROLLER)],
            execution_audit=dict(scope_completed=True,active=False,**counts,events=rows,
                                 journal=self.book.ident(OUTPUT/"execution-events.jsonl")),
            result_report=self.book.ident(OUTPUT/"result/report.json"),result_observed_status=result["status"])
        self.book.put(OUTPUT/"report.json",report)
        return report

    def verify_outer(self):
        return outer.verify_saved_outer(OUTPUT/"report.json",expected_mode="plan",
                                        manifest_path=MANIFEST,support=SUPPORT)

    def test_19_outer_saved_report_binds_controller_python_freeze_and_result(self):
        report=self.outer_fixture()
        self.assertEqual(self.verify_outer(),report)
        for path,value in ((("controller","sha256"),"00"*32),(("python","bytes"),1),
                           (("source_manifest","path"),"/hand/other-manifest"),
                           (("result_report","sha256"),"00"*32),
                           (("imported_local_files",),["/hand/unfrozen.py"]),
                           (("frozen_inputs_after",),{})):
            bad=deepcopy(report);hand.changed(bad,path,value)
            self.book.put(OUTPUT/"report.json",bad)
            with self.assertRaises(ValueError):self.verify_outer()

    def test_20_outer_four_scope_fields_are_exact_and_fail_closed(self):
        report=self.outer_fixture()
        for field,value in (("original_build_status","COMPILED"),("new_kernel_image",True),
                            ("default_runtime_adopted",True),("finalization_errors",[{}]),
                            ("new_kernel_image",0),("default_runtime_adopted",0)):
            bad=deepcopy(report);bad[field]=value
            self.book.put(OUTPUT/"report.json",bad)
            with self.assertRaises(ValueError):self.verify_outer()

    def test_21_outer_inventory_terminal_signals_and_canonical_argv_are_exact(self):
        report=self.outer_fixture()
        changes=[(("original_source_inputs",),121),(("support_source_inputs",),10),
                 (("declared_original_artifacts",),1001),(("support_source_inputs",),11.0),
                 (("exit",),False),(("pid",),True),(("signals",),[{"signal":2}]),
                 (("pending_signals_at_cutoff",),[15]),(("argv",1),"--different")]
        for path,value in changes:
            bad=deepcopy(report);hand.changed(bad,path,value)
            self.book.put(OUTPUT/"report.json",bad)
            with self.assertRaises(ValueError):self.verify_outer()

    def test_22_canonical_argv_covers_each_mode_without_unused_role_arguments(self):
        for mode in ("plan","contracts","host-contracts","host-preflight","run","acquire","replay"):
            report=self.outer_fixture(mode)
            self.assertEqual(outer.canonical_argv(mode,SUPPORT,MANIFEST,
                                                 report["operation_inputs"],OUTPUT),report["argv"])
            verified=outer.verify_saved_outer(OUTPUT/"report.json",expected_mode=mode,
                                              manifest_path=MANIFEST,support=SUPPORT)
            self.assertEqual(verified,report)

    def test_23_outer_actual_audit_rows_drive_counts_and_scope(self):
        report=self.outer_fixture("acquire")
        audit=report["execution_audit"]
        observed=outer.verify_audit(audit,"acquire",OUTPUT)
        self.assertEqual(observed,dict(system_handle_loads=1,subject_library_load_attempts=2,
            host_library_load_attempts=86,subprocess_attempts=0,rejected_attempts=0))
        for key,value in (("host_library_load_attempts",0),("scope_completed",False),("active",True)):
            altered=deepcopy(audit);altered[key]=value
            with self.assertRaises(ValueError):outer.verify_audit(altered,"acquire",OUTPUT)
        for path,value in ((("events",0,"allowed"),1),(("events",0,"path"),"/tmp/foreign"),
                           (("events",3,"path"),"/tmp/other-libc")):
            bad=deepcopy(audit);hand.changed(bad,path,value)
            self.book.raw[str(OUTPUT/"execution-events.jsonl")]=b"".join(
                (json.dumps(row)+"\n").encode() for row in bad["events"])
            bad["journal"]=self.book.ident(OUTPUT/"execution-events.jsonl")
            with self.assertRaises(ValueError):outer.verify_audit(bad,"acquire",OUTPUT)

    def test_24_outer_run_worker_argv_and_acquire_sealed_paths_bind_result(self):
        report=self.outer_fixture("run")
        worker=report["execution_audit"]["events"][-1]
        worker["argv"][-1]="/hand/wrong-observed"
        self.book.raw[str(OUTPUT/"execution-events.jsonl")]=b"".join(
            (json.dumps(row)+"\n").encode() for row in report["execution_audit"]["events"])
        report["execution_audit"]["journal"]=self.book.ident(OUTPUT/"execution-events.jsonl")
        self.book.put(OUTPUT/"report.json",report)
        with self.assertRaises(ValueError):
            outer.verify_saved_outer(OUTPUT/"report.json",expected_mode="run",
                                      manifest_path=MANIFEST,support=SUPPORT)
        report=self.outer_fixture("acquire")
        result=json.loads(self.book.raw[str(OUTPUT/"result/report.json")])
        result["libraries"]["candidate"]["sealed_path"]="/proc/self/fd/99"
        self.book.put(OUTPUT/"result/report.json",result)
        report["result_report"]=self.book.ident(OUTPUT/"result/report.json")
        self.book.put(OUTPUT/"report.json",report)
        with self.assertRaises(ValueError):
            outer.verify_saved_outer(OUTPUT/"report.json",expected_mode="acquire",
                                      manifest_path=MANIFEST,support=SUPPORT)

    def simulated_boundary(self, mode):
        value=object.__new__(outer.ExecutionBoundary)
        value.path=Path("/hand/simulated-journal")
        value.stream=io.StringIO();value.allowed={str(CONTROLLER)}
        value.roots=(SUPPORT,);value.mode=mode;value.manifest_path=MANIFEST;value.support=SUPPORT
        value.rows=[];value.active=True;value.completed=False
        value.phase="idle";value.permitted=None
        return value

    def test_25_simulated_audit_permission_is_exact_single_use_and_mode_scoped(self):
        boundary=self.simulated_boundary("host-preflight")
        with boundary.permit_host_load(outer.LIBC_PATH):
            boundary.observe("ctypes.dlopen",(outer.LIBC_PATH,))
        self.assertEqual(boundary.rows[0]["classification"],"host-load")
        self.assertEqual(boundary.phase,"idle")
        with self.assertRaises(ValueError):
            with boundary.permit_host_load(outer.LIBC_PATH):pass
        with self.assertRaises(RuntimeError):
            with boundary.permit_host_load(outer.LIBC_PATH):
                boundary.observe("ctypes.dlopen",(outer.LIBC_PATH,))
                boundary.observe("ctypes.dlopen",(outer.LIBC_PATH,))
        self.assertIs(boundary.rows[-1]["allowed"],False)
        wrong=self.simulated_boundary("plan")
        with self.assertRaises(ValueError):
            with wrong.permit_host_load(outer.LIBC_PATH):pass
        with self.assertRaises(RuntimeError):
            wrong.observe("os.system",("hand forbidden",))

    def test_26_simulated_worker_permission_rejects_changed_argv_and_unfrozen_exec(self):
        boundary=self.simulated_boundary("run")
        argv=[PYTHON,"-I","-S","-B",str(CONTROLLER),"--mode","acquire"]
        env={"PATH":"/usr/bin:/bin"}
        with boundary.permit_worker(argv,str(SUPPORT),env):
            boundary.observe("subprocess.Popen",(PYTHON,argv,str(SUPPORT),env))
        self.assertEqual(boundary.rows[-1]["classification"],"worker")
        with self.assertRaises(RuntimeError):
            with boundary.permit_worker(argv,str(SUPPORT),env):
                boundary.observe("subprocess.Popen",(PYTHON,argv+["foreign"],str(SUPPORT),env))
        with self.assertRaises(RuntimeError):
            boundary.observe("exec",(SimpleNamespace(co_filename="/hand/support/unfrozen.py"),))

    def test_27_support_manifest_inventory_is_exact_eleven_and_published_pins_hold(self):
        rows=[]
        for name in outer.SUPPORT_NAMES:
            size,digest=outer.FIXED_SUPPORT.get(name,(7,"ab"*32))
            rows.append(dict(path=name,bytes=size,sha256=digest,mode=0o644,git_blob="12"*20))
        manifest=dict(schema=outer.MANIFEST_SCHEMA,root=str(SUPPORT),files=rows)
        self.book.put(MANIFEST,manifest)
        calls=[]
        def hand_bound(path,pin):
            calls.append(str(path))
            return b"delegated-byte-check",dict(pin,path=str(path))
        with patch.object(outer,"bound",hand_bound):
            result,identity,frozen=outer.freeze_support(MANIFEST,SUPPORT)
        self.assertEqual(result,manifest)
        self.assertEqual(calls,[str(SUPPORT/name) for name in outer.SUPPORT_NAMES])
        self.assertEqual(len(frozen),12)
        for change in ("missing","extra","mode","published-size"):
            bad=deepcopy(manifest)
            if change=="missing":bad["files"].pop()
            elif change=="extra":bad["files"].append(deepcopy(rows[0]))
            elif change=="mode":bad["files"][0]["mode"]=True
            else:bad["files"][0]["bytes"]+=1
            self.book.put(MANIFEST,bad)
            with self.assertRaises(ValueError):outer.freeze_support(MANIFEST,SUPPORT)

    def test_28_actual_pure_pin_comparison_rejects_numeric_alias_and_changed_digest(self):
        path=Path("/hand/source-bytes")
        self.book.raw[str(path)]=b"independent hand bytes\n"
        pin=self.book.ident(path)
        # Use the actual pure bound() body, with only its filesystem read replaced.
        raw,actual=PURE_BOUND(path,pin)
        self.assertEqual(raw,b"independent hand bytes\n");self.assertEqual(actual,pin)
        for field,value in (("bytes",float(pin["bytes"])),("mode",True),("sha256","00"*32)):
            bad=dict(pin);bad[field]=value
            with self.assertRaises(ValueError):PURE_BOUND(path,bad)

    def test_29_one_active_controller_configuration_and_complete_u64_return(self):
        with patch.object(subject,"BOUNDARY",None),patch.object(subject,"CONFIG",None):
            subject.configure(self.boundary,source_manifest=MANIFEST,controller=CONTROLLER,
                              host_preflight=PREFLIGHT)
            with self.assertRaises(ValueError):
                subject.configure(self.boundary,source_manifest=MANIFEST,controller=CONTROLLER,
                                  host_preflight=PREFLIGHT)
        saved,row,libraries,metadata=entry_fixture(self.book)
        for value in (0x100000001,(1<<64)-1):
            saved["receipt"]["value"]=value;row["hia"]["value"]=value
            self.assertEqual(subject.verify_host_row(saved,row,libraries,metadata)["value"],value)
        saved["receipt"]["value"]=0;row["hia"]["value"]=False
        with self.assertRaises(ValueError):subject.verify_host_row(saved,row,libraries,metadata)

    def test_30_plan_remains_declaration_of86_and_separate_refusal_preflight(self):
        plan=subject.planned()
        self.assertEqual(plan["status"],"PLAN_ONLY")
        self.assertEqual((plan["candidate_calls"],plan["nonpoll_calls"],plan["poll_calls"],
                          plan["original_router_control_calls"],plan["hia_calls"]),(85,57,28,1,86))
        self.assertEqual(plan["required_target_entry_stack_bytes"],{"candidate":90640,"original":89824})
        self.assertIs(plan["separate_host_preflight_required"],True)
        self.assertEqual(plan["original_failed_build_status"],"FAIL")
        self.assertEqual((plan["saved_host_controls"],plan["saved_decoder_processes"],
                          plan["new_compilers"],plan["new_prelinks"]),(16,0,0,0))
        subject.host.invoke.assert_not_called()
        subject.host.preflight.assert_not_called()
        subject.subprocess.Popen.assert_not_called()

if __name__ == "__main__":
    unittest.main(verbosity=2)
