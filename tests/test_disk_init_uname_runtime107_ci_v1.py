#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise CI refusals with real files and small host subprocesses."""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import run_disk_init_uname_runtime107_ci_v1 as ci

class Runtime107CITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime107-ci-unit-")
        self.root = Path(self.temporary.name)
        self.checkout = self.root / "checkout"; self.checkout.mkdir()
        self.baseline = self.root / "baseline"; self.baseline.mkdir()
        self.output = self.root / "output"; self.output.mkdir()
        self.python = Path(sys.executable).resolve()
        self.fixtures = {name: ci.identity(self.python) for name in ci.FIXTURES}

    def tearDown(self):
        self.temporary.cleanup()

    def child(self, name, source):
        path = self.root / (name + ".py"); path.write_text(source)
        return path

    def specification(self, label, source, timeout=10):
        return dict(label=label, argv=[str(self.python), "-I", "-S", "-B", str(source)],
                    timeout_seconds=timeout)

    def test_output_isolation_covers_both_roots_ancestors_and_symlinks(self):
        for output in (self.checkout / "new", self.baseline / "new", self.root, self.output):
            with self.subTest(output=output), self.assertRaises(ValueError):
                ci.safe_output(output, self.baseline, checkout=self.checkout)
        alias = self.root / "alias"; alias.symlink_to(self.baseline, target_is_directory=True)
        for output in (alias, alias / "new"):
            with self.subTest(alias=output), self.assertRaises(ValueError):
                ci.safe_output(output, self.baseline, checkout=self.checkout)
        fresh = self.root / "fresh"
        self.assertEqual(ci.safe_output(fresh, self.baseline, checkout=self.checkout), fresh)
        self.assertFalse(fresh.exists())
        self.assertFalse((self.baseline / "new").exists())

    def test_actual_receipt_bytes_mode_and_original_path_are_bound(self):
        target = self.baseline / "input.bin"; target.write_bytes(b"original bytes"); target.chmod(0o644)
        row = dict(ci.identity(target), mode=0o644)
        self.assertEqual(ci.checked(row, within=self.baseline), target)
        target.write_bytes(b"original byte!")
        with self.assertRaises(ValueError): ci.checked(row)
        target.write_bytes(b"original bytes"); target.chmod(0o600)
        with self.assertRaises(ValueError): ci.checked(row)
        target.chmod(0o644)
        alias = self.root / "input-alias"; alias.symlink_to(target)
        with self.assertRaises(ValueError): ci.checked(dict(row, path=str(alias)))
        outside = self.root / "copy"; outside.write_bytes(target.read_bytes())
        with self.assertRaises(ValueError): ci.checked(ci.identity(outside), within=self.baseline)

    def test_duplicate_and_nonfinite_json_are_refused(self):
        path = self.root / "input.json"
        for raw in ('{"x":0,"x":1}', '{"x":NaN}', '{"x":Infinity}', '{"x":1e999}'):
            path.write_text(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError): ci.read_json(path)
        path.write_text('{"x":0.125}')
        self.assertEqual(ci.read_json(path), {"x":0.125})

    def test_four_stack_gates_keep_schema_and_region_counts_separate(self):
        report = dict(proofs={name: dict(status="PASS", native_regions=105,
            configured_stack_bytes=capacity, required_stack_bytes=64)
            for name, capacity in zip(ci.BASE_STACKS, ci.STACK_CAPACITIES, strict=True)})
        self.assertEqual(len(ci.stack_gates(report, 105, ci.BASE_STACKS)), 4)
        with self.assertRaises(ValueError): ci.stack_gates(report, 107, ci.BASE_STACKS)
        with self.assertRaises(KeyError): ci.stack_gates(report, 105, ci.NEW_STACKS)
        for key, value in (("native_regions", 105.0), ("required_stack_bytes", 65537), ("status", "FAIL")):
            altered = copy.deepcopy(report); altered["proofs"]["boot_stack_proof"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.stack_gates(altered, 105, ci.BASE_STACKS)

    def prepared_plan(self):
        return dict(tools={"python":ci.identity(self.python)}, fixture_tools=self.fixtures, pinned_inputs={},
            baseline_report={"path":str(self.baseline / "entry/runtime105/report.json")},
            user_views_compiler_directory=str(self.baseline / "profiles/user-views"),
            disjoint_compiler_directory=str(self.baseline / "profiles/disjoint"),
            core_compiler=str(self.baseline / "profiles/core/native-compiler-rebuilt-2"),
            qemu=str(self.baseline / "qemu/runtime/run-qemu"),
            qemu_binary=str(self.baseline / "qemu/runtime/usr/bin/qemu-system-x86_64"),
            qemu_restoration=str(self.baseline / "qemu"))

    def test_fixed_plan_keeps_original105_and_full30_campaign(self):
        prepared = self.prepared_plan()
        plan = ci.stage_plan(self.output, prepared, checkout=self.checkout)
        self.assertEqual([row["label"] for row in plan],
            ["sources","caller","owner","owner-bindings","compose","verify","guests","aggregate"])
        self.assertEqual(plan[0]["argv"][5:], ["--check-sources"])
        for row in plan:
            self.assertEqual(row["argv"][:4], [str(self.python),"-I","-S","-B"])
            self.assertNotIn("--smoke", row["argv"])
            self.assertNotIn("--retained", row["argv"])
        compose = plan[4]["argv"]
        self.assertEqual(compose[compose.index("--baseline-report")+1], prepared["baseline_report"]["path"])
        self.assertIn("--owner-report", plan[3]["argv"])
        self.assertEqual(plan[5]["argv"][5:], ["--verify-only",str(self.output/"runtime107/report.json")])
        guest, aggregate = plan[6]["argv"], plan[7]["argv"]
        for flag, key in (("--qemu","qemu"),("--qemu-binary","qemu_binary"),("--qemu-restoration","qemu_restoration")):
            self.assertEqual(guest[guest.index(flag)+1], prepared[key])
            self.assertNotIn(flag, aggregate)
        self.assertIn("--aggregate", aggregate)
        self.assertEqual(aggregate.count("--execution"), 1)
        environment = ci.stage_environment(self.output, "sources", self.fixtures)
        self.assertEqual(set(environment), {"PATH","LANG","LC_ALL","TMPDIR","MKE2FS","DEBUGFS","E2FSCK"})
        self.assertEqual(environment["TMPDIR"], str(self.output/"temporary/sources"))
        for name in ci.FIXTURES:
            self.assertEqual(environment[name.upper()], str(self.python))
        self.assertNotIn(str(self.checkout), environment["PATH"])

    def test_real_child_failure_preserves_binary_streams_and_stops_pipeline(self):
        first = self.child("failure", "import os,sys\nos.write(1,b'raw\\x00stdout\\n')\nos.write(2,b'raw stderr\\n')\nsys.exit(17)\n")
        marker = self.root/"should-not-run"
        second = self.child("later", "from pathlib import Path\nPath("+repr(str(marker))+").write_text('unexpected')\n")
        plan = [self.specification("sources", first), self.specification("caller", second)]
        prepared = self.prepared_plan()
        report = dict(runtime_qualified=False)
        states = []
        with patch.object(ci, "stage_plan", return_value=plan):
            with self.assertRaisesRegex(ValueError, "exit=17"):
                ci.run_pipeline(self.output, prepared, report,
                    lambda: states.append([(row["label"],row["status"]) for row in report.get("stages",[])]))
        self.assertFalse(marker.exists())
        self.assertEqual(len(report["stages"]), 1)
        row = ci.read_json(self.output/"stages/sources.result.json")
        self.assertEqual((row["status"],row["exit_code"],row["timed_out"]), ("FAIL",17,False))
        self.assertEqual(Path(row["stdout"]["path"]).read_bytes(), b"raw\x00stdout\n")
        self.assertEqual(Path(row["stderr"]["path"]).read_bytes(), b"raw stderr\n")
        self.assertEqual(ci.identity(row["stdout"]["path"]), row["stdout"])
        self.assertFalse((self.output/"temporary/caller").exists())
        self.assertFalse(report["runtime_qualified"])
        self.assertIn([("sources","RUNNING")], states)
        self.assertEqual(states[-1], [("sources","FAIL")])

    def test_real_timeout_preserves_streams_and_stops_owned_children(self):
        pid_file = self.root / "child.pid"
        source = ("import os,subprocess,sys,time\nfrom pathlib import Path\n"
            "child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "Path("+repr(str(pid_file))+").write_text(str(child.pid))\n"
            "os.write(1,b'before timeout\\n');os.write(2,b'diagnostic\\n')\ntime.sleep(30)\n")
        script = self.child("timeout", source)
        specification = self.specification("timeout", script, timeout=1)
        journal = []
        with self.assertRaises(subprocess.TimeoutExpired):
            ci.run_stage(self.output, specification,
                         ci.stage_environment(self.output,"timeout",self.fixtures), journal, lambda:None)
        row = ci.read_json(self.output / "stages/timeout.result.json")
        self.assertEqual(row["status"],"FAIL")
        self.assertTrue(row["timed_out"])
        self.assertIn(row["exit_code"],(-15,-9))
        ci.check_process_cleanup(row, successful=False)
        self.assertFalse(ci.live_members(row["process_group_cleanup"]["members_after"]))
        self.assertEqual(Path(row["stdout"]["path"]).read_bytes(),b"before timeout\n")
        self.assertEqual(Path(row["stderr"]["path"]).read_bytes(),b"diagnostic\n")
        self.assertTrue(pid_file.exists())
        process = Path("/proc") / pid_file.read_text() / "stat"
        if process.exists():
            self.assertEqual(process.read_text().split()[2],"Z")

    def test_real_success_preserves_literal_argv_and_private_environment(self):
        source = ("import json,os,sys,tempfile\nfrom pathlib import Path\n"
            "assert os.read(0,1)==b''\n"
            "with tempfile.TemporaryDirectory() as directory:\n"
            " result=dict(argv=sys.argv[1:],cwd=str(Path.cwd()),env=dict(os.environ),temporary_parent=str(Path(directory).parent))\n"
            "print(json.dumps(result,sort_keys=True))\n")
        script = self.child("success", source)
        specification = self.specification("probe", script)
        specification["argv"] += ["--literal","a b;c"]
        environment = ci.stage_environment(self.output,"probe",self.fixtures)
        journal = []
        with patch.dict(os.environ, {"UNRELATED_PARENT_VALUE":"must-not-leak"}):
            row = ci.run_stage(self.output,specification,environment,journal,lambda:None,cwd=self.checkout)
        result = ci.read_json(row["stdout"]["path"])
        self.assertEqual(result["argv"],["--literal","a b;c"])
        self.assertEqual(result["cwd"],str(self.checkout))
        self.assertEqual(result["env"],environment)
        self.assertEqual(result["temporary_parent"],environment["TMPDIR"])
        self.assertEqual(row["status"],"PASS")
        ci.check_process_cleanup(row, successful=True)
        changed=copy.deepcopy(row);changed["process_group_cleanup"]["members_after"]=[dict(pid=row["pid"],state="S")]
        with self.assertRaises(ValueError):ci.check_process_cleanup(changed,successful=True)
        changed=copy.deepcopy(row);changed["process_group_cleanup"]["process_group"]+=1
        with self.assertRaises(ValueError):ci.check_process_cleanup(changed,successful=True)
        self.assertEqual(row["argv"],specification["argv"])
        self.assertEqual(row["environment"],environment)
        self.assertEqual(ci.read_json(self.output/"stages/probe.result.json"),row)
        self.assertEqual(Path(row["stderr"]["path"]).read_bytes(),b"")
    def test_normal_exit_with_live_background_child_is_failed_and_cleaned(self):
        pid_file = self.root / "background.pid"
        script = self.child("background", "import subprocess,sys\nfrom pathlib import Path\n"
            "child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "Path("+repr(str(pid_file))+").write_text(str(child.pid))\nprint('leader completed')\n")
        specification = self.specification("background", script)
        journal = []
        with self.assertRaisesRegex(ValueError, "background work was still running"):
            ci.run_stage(self.output, specification,
                         ci.stage_environment(self.output, "background", self.fixtures), journal, lambda: None)
        row = ci.read_json(self.output / "stages/background.result.json")
        self.assertEqual((row["status"], row["exit_code"], row["timed_out"]), ("FAIL", 0, False))
        cleanup = ci.check_process_cleanup(row, successful=False)
        self.assertEqual(cleanup["status"], "NO_LIVE_MEMBERS")
        self.assertIn(int(pid_file.read_text()), [member["pid"] for member in cleanup["members_before"]])
        self.assertTrue(ci.live_members(cleanup["members_before"]))
        self.assertFalse(ci.live_members(cleanup["members_after"]))
        self.assertIn("SIGTERM", cleanup["signals_sent"])
        self.assertEqual(Path(row["stdout"]["path"]).read_bytes(), b"leader completed\n")
        with self.assertRaisesRegex(ValueError, "background work was still running"):
            ci.check_process_cleanup(row, successful=True)
        process = Path("/proc") / pid_file.read_text() / "stat"
        if process.exists():
            self.assertIn(process.read_text().rsplit(")", 1)[1].split()[0], ("Z", "X"))

    def clock_fixture(self):
        for directory in (self.output/"runtime107", self.output/"guest", self.baseline/"entry/runtime105"):
            directory.mkdir(parents=True, exist_ok=True)
        built = {}
        original = {}
        for source, directory, history in (
            (built, self.output/"runtime107", 1000000000000000000),
            (original, self.baseline/"entry/runtime105", 2000000000000000000)):
            for name in ("image", "linked"):
                (directory/name).write_bytes((str(directory)+name+" unit fixture").encode())
            source["executable"] = dict(image=ci.identity(directory/"image"),
                linked=ci.identity(directory/"linked"), image_frozen_monotonic_ns=history)
            ci.save(directory/"report.json", source)
        prepared = dict(baseline_report=ci.identity(self.baseline/"entry/runtime105/report.json"),
            tools=dict(python=ci.identity(self.python)))
        views = {}
        for role, count, source, receipt in (
            ("runtime107", 107, built, ci.identity(self.output/"runtime107/report.json")),
            ("unconnected105", 105, original, prepared["baseline_report"])):
            views[role] = dict(schema="unit-provider-view-"+str(count), native_linked_object_count=count,
                source_report=receipt, executable=source["executable"],
                image_frozen_monotonic_ns=source["executable"]["image_frozen_monotonic_ns"],
                fixture_not_kernel_evidence=True)
        subjects = {role: dict(provider_schema=view["schema"],
            native_linked_object_count=view["native_linked_object_count"], source_report=view["source_report"],
            runtime_image=view["executable"]["image"], linked_image=view["executable"]["linked"],
            historical_image_frozen_monotonic_ns=view["image_frozen_monotonic_ns"],
            complete_provider_view_sha256=ci.hashlib.sha256(json.dumps(
                view,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest())
            for role, view in views.items()}
        schema="heptakernel.runtime107-execution-clock.v1"
        clock=dict(schema=schema,status="BOUND",
            clock_domain=dict(schema=schema+".domain",clock="CLOCK_MONOTONIC",
                boot_id="00000000-0000-0000-0000-000000000001",time_namespace=dict(device=4,inode=1),
                time_namespace_offsets=dict(monotonic=[0,0],boottime=[0,0])),
            binding_started_monotonic_ns=10,binding_completed_monotonic_ns=20,subjects=subjects,
            producer=dict(python=prepared["tools"]["python"],
                provider=ci.identity(ci.ROOT/"tools/disk_init_uname_runtime107_provider_v1.py")),
            original_reports_rewritten=False,historical_timestamps_compared_across_clock_domains=False,
            new_guest_executions=0)
        path=self.output/"guest/execution-clock.json";ci.save(path,clock)
        receipt=ci.identity(path)
        guest=dict(unconnected_image=original["executable"]["image"],execution_clock=receipt,
            current_execution_clock_bound=True,historical_timestamps_compared_across_clock_domains=False,
            all_inputs_frozen_monotonic_ns=30)
        for role, key, filename in (
            ("runtime107","provider_view","provider-view.json"),
            ("unconnected105","unconnected_provider_view","unconnected-provider-view.json")):
            view_path=self.output/"guest"/filename
            ci.save(view_path,dict(views[role],execution_clock=dict(receipt=receipt,record=clock)))
            guest[key]=ci.identity(view_path)
        ci.save(self.output/"guest/report.json",guest)
        return built,guest,prepared,clock

    def test_saved_clock_identity_rejects_history_rewrite_without_sampling_current_time(self):
        built,guest,prepared,clock=self.clock_fixture()
        with patch.object(ci.time,"monotonic_ns",side_effect=AssertionError("clock sampled during readback")):
            self.assertEqual(ci.execution_clock_gate(guest,built,prepared,self.output),guest["execution_clock"])
        self.assertGreater(built["executable"]["image_frozen_monotonic_ns"],guest["all_inputs_frozen_monotonic_ns"])
        for key,value in (("current_execution_clock_bound",False),
                          ("historical_timestamps_compared_across_clock_domains",True),
                          ("all_inputs_frozen_monotonic_ns",20)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                ci.execution_clock_gate(dict(guest,**{key:value}),built,prepared,self.output)
        changed=copy.deepcopy(built);changed["executable"]["image_frozen_monotonic_ns"]+=1
        with self.assertRaisesRegex(ValueError,"original image or history"):
            ci.execution_clock_gate(guest,changed,prepared,self.output)
        path=Path(guest["execution_clock"]["path"]);raw=path.read_bytes()
        clock["status"]="UNBOUND";ci.save(path,clock)
        with self.assertRaisesRegex(ValueError,"clock is missing, relocated, or changed"):
            ci.execution_clock_gate(guest,built,prepared,self.output)
        path.write_bytes(raw)
        view_path=Path(guest["provider_view"]["path"])
        changed=ci.read_json(view_path);changed["fixture_not_kernel_evidence"]=False;ci.save(view_path,changed)
        altered=dict(guest,provider_view=ci.identity(view_path))
        with self.assertRaisesRegex(ValueError,"complete original view"):
            ci.execution_clock_gate(altered,built,prepared,self.output)

    def test_aggregate_refuses_reexecution_scope_promotion_and_wrong_image(self):
        built,guest,prepared,_=self.clock_fixture()
        aggregate=dict(schema=ci.GUEST_SCHEMA+".aggregate",status="PASS",full_linux_acceptance="HOLD",
            default_runtime_installed=False,runtime_qualified=True,complete_production_matrix_qualified=True,
            bounded_owned_uname_qualified=True,original_observer_functions_unchanged=True,
            every_captured_case_semantically_replayed=True,new_guest_executions=0,
            new_native_subject_calls=0,new_hia_compiler_invocations=0,recorded_guest_executions=30,
            retained_cases=24,uname_cases=4,negative_controls=2,positive_and_retained_boots=28,
            native_linked_object_count=107,execution=ci.identity(self.output/"guest/report.json"),
            build_report=ci.identity(self.output/"runtime107/report.json"),
            runtime_image=built["executable"]["image"],unconnected_report=prepared["baseline_report"],
            unconnected_image=guest["unconnected_image"],execution_clock=guest["execution_clock"],
            saved_execution_clock_reused=True)
        self.assertEqual(ci.aggregate_counts(aggregate,guest,built,prepared,self.output)["new_guest_executions"],0)
        for key,value in (("new_guest_executions",1),("new_native_subject_calls",1),
                          ("new_hia_compiler_invocations",1),("recorded_guest_executions",28),
                          ("retained_cases",23),("negative_controls",2.0),("full_linux_acceptance","PASS"),
                          ("runtime_qualified",False),("default_runtime_installed",True),
                          ("runtime_image",guest["unconnected_image"]),("saved_execution_clock_reused",False),
                          ("execution_clock",dict(guest["execution_clock"],sha256="0"*64))):
            with self.subTest(key=key),self.assertRaises(ValueError):
                ci.aggregate_counts(dict(aggregate,**{key:value}),guest,built,prepared,self.output)


    def test_preflight_refuses_wrong_generation_and_external_ancestor_without_execution(self):
        entry=self.baseline/"entry";entry.mkdir()
        runtime=entry/"runtime105";runtime.mkdir()
        image=runtime/"image";image.write_bytes(b"identity-gate unit fixture")
        (self.baseline/"context.json").write_text('{"fixture_tools":{}}\n')
        outside=self.root/"outside-report.json";outside.write_text('{"not":"an ancestor"}\n')
        template=dict(schema=ci.SCHEMAS[105],status="BUILT",native_linked_object_count=105,
            output=str(runtime),full_linux_acceptance="HOLD",runtime_qualified=False,
            default_runtime_installed=False,hia_compiler_invocations=0,new_native_calls=0,guest_executions=0,
            executable=dict(linked=ci.identity(image),image=ci.identity(image)),baseline_report=ci.identity(outside))
        for change in ({"schema":ci.SCHEMAS[104]},{},{"new_native_calls":False}):
            report=dict(template,**change)
            ci.save(runtime/"report.json",report)
            ci.save(entry/"report.json",dict(schema="heptakernel.production-kernel-entry.v3",
                status="BUILT",mode="fresh",native_objects=105,output=str(entry),
                composition_report=ci.identity(runtime/"report.json")))
            before=(runtime/"report.json").read_bytes()
            with self.subTest(change=change),patch.object(ci.subprocess,"Popen",side_effect=AssertionError("unexpected process")):
                with self.assertRaises(ValueError):ci.preflight(self.baseline,checkout=self.checkout)
            self.assertEqual((runtime/"report.json").read_bytes(),before)

if __name__=="__main__":
    unittest.main()
