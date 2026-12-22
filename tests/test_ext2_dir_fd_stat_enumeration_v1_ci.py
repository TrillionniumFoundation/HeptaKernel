#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline CI boundary checks; two ordinary Python process controls, no HIA."""
import ast, contextlib, copy, io, json, os, sys, tarfile, tempfile, unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import run_ext2_dir_fd_stat_enumeration_v1_ci as ci

def fixture(items):
    output=io.BytesIO();rows={}
    with tarfile.open(fileobj=output,mode="w:xz") as archive:
        for name,body,kind in items:
            info=tarfile.TarInfo(name);info.mode=0o600;info.type=kind
            if kind==tarfile.REGTYPE:
                info.size=len(body);archive.addfile(info,io.BytesIO(body))
            else:
                info.linkname="elsewhere";archive.addfile(info)
            rows[name]=dict(bytes=len(body),mode=0o600,sha256=ci.sha(body),git_blob=ci.git_blob(body))
    return output.getvalue(),rows


@contextlib.contextmanager
def control_directory(label):
    retained=os.environ.get("DIRFD_STAT_ENUM_V1_CI_CONTROL_OUTPUT")
    if retained:
        root=Path(retained)
        assert root.is_absolute() and root.resolve()==root and not root.is_relative_to(ROOT)
        path=root/label;path.mkdir(parents=True,exist_ok=False,mode=0o700)
        yield str(path)
    else:
        with tempfile.TemporaryDirectory() as path:
            yield path


def synthetic_reports(output):
    """Schema fixtures only: these dictionaries contain no executed HIA evidence."""
    names=("tests/synthetic-enumeration-model","tools/synthetic-graph-input")
    rows={name:dict(path=str(ROOT/name),bytes=1,sha256=ci.sha(b"x")) for name in names}
    source_rows={names[0]:rows[names[0]]}
    exports=["synthetic_export_"+str(i) for i in range(9)]
    model=dict(total_model_calls=509,retained_flow_calls=401,isolated_calls=108,
      original_fixture_specs=34,original_protocol_refusals=53,original_protocol_positive_steps=3,
      entries={"synthetic":509},phases={"synthetic":509})
    qualification=dict(required_retained_allocation_flows=11,required_negative_loader_controls=2,
      native_setup_credit_scope="only eleven retained lifecycle sequences",four_continuous_allocations=True,
      ordinary_only=True,actual_usercopy_calls=0,scripted_completion_fields_only=True,
      physical_grants_or_allocator_transitions_qualified=False,actual_usercopy_or_syscall_capture_qualified=False,
      full_linux_acceptance="HOLD")
    def host(mode,inputs):
        return dict(schema="heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-host.v1",
          status="PASS",mode=mode,calls_finalized=True,model=copy.deepcopy(model),
          qualification=copy.deepcopy(qualification),source_inputs=copy.deepcopy(inputs),
          calls=dict(attempted=0,returned=0),new_library_loads=0,library_load_attempts=0,
          admitted_library_loads=0,new_decoder_processes=0,new_hia_compiles=0,new_gate_calls=0,
          guest_executions=0,privileged_calls=0,physical_access_qualified=False,default_runtime_adopted=False,
          source_audit=dict(missing=[],declared_inputs=len(inputs),read_paths=sorted(inputs),processes=[],native_library_events=[]),
          observation_controls=dict(synthetic_controls=12,new_native_calls=0,new_library_loads=0))
    source=host("source-only",source_rows);native=host("native",rows);saved=host("saved",rows)
    native.update(calls=dict(attempted=509,returned=509,entries={"synthetic":509},
      attempted_entries={"synthetic":509},phases={"synthetic":509},attempted_phases={"synthetic":509}),
      library_load_attempts=3,new_library_loads=2,admitted_library_loads=1,
      load_controls=[{"synthetic":True},{"synthetic":True}],new_decoder_processes=2,
      lifecycle=[dict(actual_native_calls=41 if i==0 else 36,retained_allocations=[None]*4,
        init_and_opens_actually_called=True,only_declared_caller_patches=True,
        scripted_completion_is_not_usercopy=True,complete_shared_directory_walk=True,
        physical_grant_qualified=False,synthetic=True) for i in range(11)])
    native["source_audit"]["native_library_events"]=[{"synthetic":True} for _ in range(3)]
    saved.update(new_decoder_processes=2,replay=dict(original_returns=509,
      retained_allocation_flows=11,retained_flow_calls=401,isolated_calls=108,
      all_four_full_buffers_and_guards=True,only_declared_caller_writes_rechecked=True),
      load_control_replay=dict(saved_controls=2,new_library_loads=0,new_native_calls=0))
    graph=dict(schema="heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-native.v2",status="COMPILED",
      objects={name:{} for name in ("enumeration","owner","coordinator","linear","snapshot","emitter")},
      binding=dict(composition=dict(roles=["enumeration","owner","coordinator","linear","snapshot","emitter"],
        objects=6,records=15,relocations=6,export_count=9,metadata_bytes=4992,exports=exports),
        active_enumeration_contract={},active_fstat_owner_contract={}),source_inputs=copy.deepcopy(rows),
      actual_hia_compiler_processes=13,actual_native_gate_calls=1,subject_host_calls=0,
      privileged_subject_operations=0,guest_executions=0,compilers={"synthetic":True},qualifications={"synthetic":True},
      stack=dict(status="PASS",fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        external_call_return_bytes=8,all_declared_export_analyses_attempted=True,
        all_declared_complete_export_graphs_analyzed=True,exports={name:{} for name in exports},
        declared_export_count=9,analysis_failures={},policy_failures={},required_stack_bytes=65536))
    tools=dict(status="PASS",new_bootstraps=0,compilers=graph["compilers"],qualifications=graph["qualifications"])
    return dict(source=source,tools=tools,graph=graph,native=native,saved=saved),rows

def write_synthetic_reports(output,reports):
    for name in reports:(output/name).mkdir(exist_ok=True)
    for name in ("source","tools","graph"):ci.save(output/name/"report.json",reports[name])
    bound={k:ci.identity(output/"graph/report.json")[k] for k in ("path","bytes","sha256")}
    reports["native"]["graph_report"]=bound;reports["saved"]["graph_report"]=bound
    ci.save(output/"native/report.json",reports["native"])
    reports["saved"]["original_report"]={k:ci.identity(output/"native/report.json")[k] for k in ("path","bytes","sha256")}
    ci.save(output/"saved/report.json",reports["saved"])

class ContractTests(unittest.TestCase):
    def test_complete_archive_identity(self):
        raw,rows=fixture([("qualified-tools/core/tool",b"abc",tarfile.REGTYPE),
                          ("historical/report",b"FAIL",tarfile.REGTYPE)])
        contents,total=ci.validated_members(raw,rows,maximum_payload=7)
        self.assertEqual(contents,{"qualified-tools/core/tool":b"abc","historical/report":b"FAIL"})
        self.assertEqual(total,7)

    def test_archive_member_rejections(self):
        cases=[
          [("../escape",b"x",tarfile.REGTYPE)],
          [("/absolute",b"x",tarfile.REGTYPE)],
          [("./alias",b"x",tarfile.REGTYPE)],
          [("tool",b"",tarfile.SYMTYPE)],
          [("tool",b"",tarfile.LNKTYPE)],
          [("tool",b"",tarfile.FIFOTYPE)],
          [("tool",b"x",tarfile.REGTYPE),("tool",b"x",tarfile.REGTYPE)]]
        for items in cases:
            with self.subTest(items=items):
                raw,rows=fixture(items)
                with self.assertRaises(AssertionError):ci.validated_members(raw,rows,maximum_payload=128)

    def test_archive_bytes_mode_inventory_limits(self):
        raw,rows=fixture([("tool",b"abc",tarfile.REGTYPE)])
        changes=[{},dict(rows,missing=rows["tool"]),{"tool":dict(rows["tool"],sha256="0"*64)},
          {"tool":dict(rows["tool"],bytes=2)},{"tool":dict(rows["tool"],mode=0o755)}]
        for expected in changes:
            with self.subTest(expected=expected):
                with self.assertRaises(AssertionError):ci.validated_members(raw,expected,maximum_payload=128)
        with self.assertRaises(AssertionError):ci.validated_members(raw,rows,maximum_payload=2)

    def test_command_order_and_original_cli(self):
        output=Path("/ordinary-ci-test")
        commands=ci.command_plan(output)
        self.assertEqual([name for name,_ in commands],
          ["author","author-controls","ci-controls","source","restore","build","native","saved"])
        for name,argv in commands:
            self.assertEqual(argv[:4],[sys.executable,"-I","-S","-B"])
            self.assertNotIn("--kernel-compiler-dir",argv)
            self.assertFalse(any("qemu" in word for word in argv))
        by=dict(commands)
        self.assertIn("--source-only",by["source"])
        self.assertEqual(by["build"][by["build"].index("--core-compiler")+1],
          str(output/"tools/qualified-tools/core/native-compiler-rebuilt-2"))
        self.assertIn("--views-compiler-dir",by["build"]);self.assertIn("--disjoint-compiler-dir",by["build"])
        self.assertEqual(by["native"][by["native"].index("--graph-report")+1],str(output/"graph/report.json"))
        self.assertEqual(by["saved"][by["saved"].index("--verify-only")+1],str(output/"native/report.json"))
        for word in ("--core-compiler","--views-compiler-dir","--disjoint-compiler-dir","--graph-report"):
            self.assertNotIn(word,by["saved"])

    def test_nonzero_process_keeps_raw_failure(self):
        with control_directory("nonzero") as name:
            output=Path(name)
            argv=[sys.executable,"-I","-S","-B","-c","import sys;print('actual-before-exit');sys.stderr.write('actual-stderr\\n');sys.exit(7)"]
            with self.assertRaises(AssertionError):
                ci.run_stage(output,"nonzero",argv,timeout=10,environment=dict(os.environ))
            row=json.loads((output/"commands/nonzero.json").read_bytes())
            self.assertEqual((row["status"],row["exit_code"],row["timed_out"]),("FAIL",7,False))
            self.assertEqual((output/"commands/nonzero.stdout").read_bytes(),b"actual-before-exit\n")
            self.assertEqual((output/"commands/nonzero.stderr").read_bytes(),b"actual-stderr\n")

    def test_timeout_keeps_partial_stream(self):
        with control_directory("timeout") as name:
            output=Path(name)
            argv=[sys.executable,"-I","-S","-B","-c","import time;print('actual-before-timeout',flush=True);time.sleep(20)"]
            with self.assertRaises(ci.subprocess.TimeoutExpired):
                ci.run_stage(output,"timeout",argv,timeout=1,environment=dict(os.environ))
            row=json.loads((output/"commands/timeout.json").read_bytes())
            self.assertEqual(row["status"],"FAIL");self.assertTrue(row["timed_out"])
            self.assertTrue(row["started"]);self.assertIsNotNone(row["exit_code"])
            self.assertEqual((output/"commands/timeout.stdout").read_bytes(),b"actual-before-timeout\n")

    def test_failure_archive_does_not_promote(self):
        with control_directory("failure-archive") as name:
            output=Path(name)/"failure";output.mkdir()
            ci.save(output/"report.json",dict(status="FAIL",error="synthetic packaging fixture"))
            (output/"actual.stdout").write_bytes(b"partial\0bytes")
            original=(output/"report.json").read_bytes()
            ci.archive_output(output)
            report=json.loads((Path(name)/"failure-archive-manifest.json").read_bytes())
            self.assertEqual(report["status"],"ARCHIVE_INTEGRITY_PASS")
            self.assertEqual(report["source_campaign_status"],"FAIL")
            self.assertEqual((output/"report.json").read_bytes(),original)
            self.assertEqual(set(report["members"]),{"report.json","actual.stdout"})

    def test_triggers_cover_current_inputs(self):
        workflow=(ROOT/ci.WORKFLOW).read_text()
        triggers=[]
        for line in workflow.splitlines():
            if line.startswith("      - '"):triggers.append(ast.literal_eval(line.strip()[2:]))
        required={p.relative_to(ROOT).as_posix() for p in ci.input_paths()}-{"Makefile"}
        self.assertEqual(set(triggers),required)
        self.assertTrue(all(triggers.count(name)==2 for name in required))
        self.assertIn("cancel-in-progress: false",workflow)
        self.assertNotIn("workflow_dispatch:",workflow)
        self.assertIn("if: always()",workflow)
        self.assertIn("--archive-only",workflow)
        self.assertIn("actions/upload-artifact@",workflow)

    def test_make_saved_is_independent(self):
        make=(ROOT/ci.MAKE).read_text()
        start=make.index("verify-ext2-dir-fd-stat-enumeration-v1-saved:\n")
        saved=make[start:]
        self.assertIn("--verify-only",saved)
        self.assertNotIn("--graph-report",saved)
        self.assertNotIn("--core-compiler",saved)
        self.assertIn("DIRFD_STAT_ENUM_V1_CORE_COMPILER ?=\n",make)
        self.assertIn("-I -S -B",saved)
        self.assertIn("include "+ci.MAKE,(ROOT/"Makefile").read_text())


    def test_report_shapes_accept_source_only_subset(self):
        with tempfile.TemporaryDirectory() as name:
            output=Path(name);reports,rows=synthetic_reports(output)
            write_synthetic_reports(output,reports)
            result=ci.validate_reports(output,rows)
            self.assertEqual(result["new_subject_host_calls"],509)
            self.assertEqual(result["retained_native_lifecycle_calls"],401)
            self.assertEqual(result["model_established_isolated_calls"],108)
            self.assertEqual(result["saved_new_subject_calls"],0)
            self.assertLess(set(reports["source"]["source_inputs"]),set(reports["native"]["source_inputs"]))

    def test_report_shapes_refuse_old_graph_and_raised_budget(self):
        changes=[
          lambda r:r["graph"].update(schema="heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-native.v1"),
          lambda r:r["graph"]["binding"]["composition"].update(objects=5,records=12,relocations=5,export_count=7,metadata_bytes=4000),
          lambda r:r["graph"]["stack"].update(fixed_stack_bytes=73728),
          lambda r:r["graph"]["stack"].update(required_stack_bytes=65537),
          lambda r:r["graph"]["stack"].update(analysis_failures={"synthetic_export_0":"missing analysis"}),
          lambda r:r["graph"].update(actual_hia_compiler_processes=11)]
        for change in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output);change(reports)
                write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_report_shapes_refuse_counts_loads_or_closure_drift(self):
        def old_requirements(reports):
            for name in ("source","native","saved"):
                q=reports[name]["qualification"]
                q["retained_allocation_flows"]=q.pop("required_retained_allocation_flows")
        def fake_source_equality(reports):
            reports["source"]["source_inputs"]=copy.deepcopy(reports["native"]["source_inputs"])
            reports["source"]["source_audit"].update(
              declared_inputs=len(reports["source"]["source_inputs"]),read_paths=sorted(reports["source"]["source_inputs"]))
        changes=[
          lambda r:r["native"]["calls"].update(returned=508),
          lambda r:r["saved"].update(new_library_loads=1),
          lambda r:r["saved"]["replay"].update(original_returns=508),
          lambda r:r["saved"]["source_inputs"].pop("tools/synthetic-graph-input"),
          lambda r:r["source"]["source_audit"].update(read_paths=[]),
          old_requirements,fake_source_equality]
        for change in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output);change(reports)
                write_synthetic_reports(output,reports)
                with self.assertRaises((AssertionError,KeyError)):ci.validate_reports(output,rows)

if __name__=="__main__":
    unittest.main()
