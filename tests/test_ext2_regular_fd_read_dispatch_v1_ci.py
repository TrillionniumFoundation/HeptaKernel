#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline CI boundary checks; two ordinary Python process controls, no HIA."""
import ast, contextlib, copy, io, json, os, sys, tarfile, tempfile, unittest
from pathlib import Path
from unittest import mock
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import run_ext2_regular_fd_read_dispatch_v1_ci as ci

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
    """Synthetic report-shape fixtures: no HIA, libraries or subjects executed."""
    names=("tests/synthetic-model","tools/synthetic-graph")
    rows={name:dict(path=str(ROOT/name),bytes=1,sha256=ci.sha(b"x")) for name in names}
    host_rows={name:dict(row,mode=0o644 if index==0 else 0o755)
               for index,(name,row) in enumerate(rows.items())}
    source_rows={names[0]:host_rows[names[0]]}
    entries={"native_ext2_dir_fd_dispatch":1468,"native_ext2_dir_fd_init":18,
      "native_ext2_dir_fd_open":37,"native_ext2_regular_fd_open_v1":92,
      "native_ext2_dir_owned_probe":98,"native_ext2_dir_owned_replay":91}
    replacements=[dict(synthetic=True,index=i) for i in range(7)]
    model=dict(total_model_calls=1804,retained_flow_calls=539,isolated_calls=1265,
      original_fixture_specs=34,original_protocol_refusals=53,original_protocol_positive_steps=3,
      regular_golden_calls=181,seek_golden_calls=152,read_golden_calls=689,
      regular_retained_flow_calls=42,seek_retained_flow_calls=48,read_retained_flow_calls=48,
      regular_retained_flow_count=2,seek_retained_flow_count=2,read_retained_flow_count=2,
      original_read_steps_through_dispatch=23,old_owner_setup_entries_in_read_flows=25,
      total_standalone_read_entry_calls=0,total_dispatch_entry_calls=1468,
      unchanged_routed_matrix_calls=1669,compact_directory_error_isolated_calls=135,
      compact_directory_error_retained_flow_calls=0,compact_directory_error_read_provider_calls=0,
      compact_directory_error_actual_native_setup=0,entries=entries,phases={"synthetic":1804},
      replacement_manifest=replacements,retained_flows=[],synthetic=True)
    flows=[]
    specs=[("directory",i,41 if i==0 else 36) for i in range(11)]
    specs +=[(kind,i,n) for kind,counts in (("regular",(21,21)),("seek",(24,24)),("read",(27,21)))
             for i,n in enumerate(counts)]
    for kind,index,n in specs:
        name=(kind+"-lifecycle/" if kind!="directory" else "directory/")+str(index)
        final=dict(kind="summary",scenario=name,model_calls=n,synthetic=True,
          complete_shared_directory_walk=kind=="directory",
          final_buffers=[dict(bytes=size,sha256="0"*64) for size in (1024,1336192,122880,4096)])
        if kind!="directory":
            final.update(regular_inode_lifecycle=True,protocol_remains_fresh=True,
              immutable_image_sha256="1"*64,seek_v1_lifecycle=kind=="seek")
        if kind=="read":
            final.update(read_v1_lifecycle=True,routed_read_v1_lifecycle=True,
              standalone_read_entry_calls=0,original_read_steps_through_dispatch=(13,10)[index],
              old_owner_setup_calls=(14,11)[index])
        flow=dict(name=name,actual_native_calls=n,retained_allocations=[None]*4,
          steps=[{"synthetic":True} for _ in range(n)],final_model=copy.deepcopy(final),
          init_and_opens_actually_called=True,only_declared_caller_patches=True,
          scripted_completion_is_not_usercopy=True,physical_grant_qualified=False,
          complete_shared_directory_walk=kind=="directory",synthetic=True)
        if kind!="directory":
            flow.update(regular_inode_lifecycle=True,inactive_protocol_initialized_before_allocation=True,
              image_sha256="1"*64)
        model["retained_flows"].append(final);flows.append(flow)
    qualification=dict(required_retained_allocation_flows=17,retained_flow_calls=539,
      required_negative_loader_controls=2,required_regular_retained_flows=2,
      required_new_seek_retained_flows=2,required_new_read_retained_flows=2,
      required_new_read_entries_in_flows=23,required_old_owner_setup_entries_in_read_flows=25,
      standalone_read_subject_entry_calls=0,required_dispatcher_calls=1468,required_isolated_calls=1265,
      unchanged_directory_calls=509,unchanged_directory_flow_calls=401,
      regular_retained_flow_calls=42,new_seek_retained_flow_calls=48,new_read_retained_flow_calls=48,
      regular_golden_calls=181,new_seek_golden_calls=152,lifted_read_golden_calls=689,
      prior_matrix_calls=932,unchanged_prior_matrix_returns=930,versioned_prior_matrix_returns=2,
      versioned_known_nonread_golden_returns=3,original_routed_matrix_calls=1669,
      compact_directory_error_isolated_calls=135,compact_directory_error_retained_flow_calls=0,
      compact_directory_error_read_provider_calls=0,synthetic_comparison_controls=47,
      retained_observer_controls=36,retained_routed_observer_controls=44,new_compact_directory_error_controls=3,
      actual_usercopy_calls=0,guest_executions=0,dispatch_read_view_indices=[0,1,3],
      owner_operation_system_unchanged=True,four_continuous_allocations=True,ordinary_only=True,
      scripted_completion_fields_only=True,physical_grants_or_allocator_transitions_qualified=False,
      actual_usercopy_or_syscall_capture_qualified=False,default_runtime_adopted=False,
      full_linux_acceptance="HOLD",replacement_manifest=replacements,
      native_setup_credit_scope="only seventeen retained lifecycle sequences, including six regular/seek/read sequences")
    contract=dict(dispatcher_operation="native_ext2_dir_fd_dispatch",
      standalone_read_provider="native_ext2_regular_read_owner_v1",standalone_read_subject_entry_calls=0,
      read_view_indices=[0,1,3],original_read_steps_through_dispatch=23,
      old_owner_setup_calls_in_read_flows=25,
      request_patch_contract="INIT none; original read/pread 0:8+24:56; old setup 0:8+24:48",
      system_unchanged=True,native_setup_credit=False,existing_oracles_or_module_globals_modified=False,
      standalone_ancestor_observer_imported=False,compact_error_isolated_rows=135,
      compact_error_native_setup_credit=False,compact_error_read_provider_calls=0,replacements=replacements)
    def host(mode,inputs):
        return dict(schema="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-host.v1",
          status="PASS",mode=mode,calls_finalized=True,model=copy.deepcopy(model),
          qualification=copy.deepcopy(qualification),source_inputs=copy.deepcopy(inputs),
          oracle_binding=dict(regular_owner_model_contract=copy.deepcopy(contract)),
          calls=dict(attempted=0,returned=0),new_library_loads=0,library_load_attempts=0,
          admitted_library_loads=0,new_decoder_processes=0,new_hia_compiles=0,new_gate_calls=0,
          guest_executions=0,privileged_calls=0,physical_access_qualified=False,default_runtime_adopted=False,
          source_audit=dict(missing=[],declared_inputs=len(inputs),read_paths=sorted(inputs),
            processes=[],native_library_events=[]),
          observation_controls=dict(synthetic_controls=47,retained_routed_controls=44,
            new_compact_directory_error_controls=3,new_native_calls=0,new_library_loads=0),synthetic=True)
    source=host("source-only",source_rows);native=host("native",host_rows);saved=host("saved",host_rows)
    native.update(calls=dict(attempted=1804,returned=1804,entries=copy.deepcopy(entries),
      attempted_entries=copy.deepcopy(entries),phases={"synthetic":1804},attempted_phases={"synthetic":1804}),
      library_load_attempts=3,new_library_loads=2,admitted_library_loads=1,
      load_controls=[{"synthetic":True},{"synthetic":True}],new_decoder_processes=2,lifecycle=flows)
    native["source_audit"]["native_library_events"]=[{"synthetic":True} for _ in range(3)]
    replay=dict(original_returns=1804,retained_allocation_flows=17,retained_flow_calls=539,
      isolated_calls=1265,unchanged_directory_returns=509,regular_golden_returns=181,
      seek_golden_returns=152,regular_continuous_returns=42,seek_continuous_returns=48,
      read_continuous_returns=48,lifted_read_golden_returns=689,
      original_read_steps_through_dispatch=23,old_owner_setup_returns_in_read_flows=25,
      standalone_read_entry_returns=0,dispatcher_entry_returns=1468,prior_matrix_returns=932,
      unchanged_prior_matrix_returns=930,versioned_prior_matrix_returns=2,
      versioned_known_nonread_golden_returns=3,original_routed_matrix_returns=1669,
      compact_directory_error_returns=135,supplemental_215_returns=0,new_native_calls=0,
      new_library_loads=0,new_compiler_processes=0,actual_usercopy_calls=0,privileged_calls=0,
      guest_executions=0,entries=copy.deepcopy(entries),phases={"synthetic":1804},
      replacement_manifest=replacements,all_four_full_buffers_and_guards=True,
      only_declared_caller_writes_rechecked=True,synthetic=True)
    saved.update(new_decoder_processes=2,replay=replay,
      load_control_replay=dict(saved_controls=2,new_library_loads=0,new_native_calls=0))
    for report in (native,saved):
        report["source_audit"]["processes"]=[dict(executable="/usr/bin/objdump",
          argv=["/usr/bin/objdump","synthetic-not-executed"],phase="graph-verification") for _ in range(2)]
    graph=dict(schema="heptakernel.ext2-regular-fd-read-dispatch-v1-enumeration-native.v1",
      status="COMPILED",objects={name:{} for name in ci.EXPECTED_ROLES},
      binding=dict(composition=dict(roles=list(ci.EXPECTED_ROLES),objects=7,records=18,
        relocations=7,export_count=11,metadata_bytes=5984,exports=list(ci.EXPECTED_EXPORTS)),
        active_enumeration_contract={},active_regular_read_dispatch_owner_contract={},
        active_read_provider_contract={},retained_read_provider_export="native_ext2_regular_read_owner_v1",
        read_provider_external_imports=[],read_dispatcher_connection_declared=True,
        six_non_owner_role_contracts_unchanged=True),
      source_inputs=copy.deepcopy(rows),actual_hia_compiler_processes=15,
      subject_hia_processes_started=14,actual_native_gate_calls=1,subject_library_loaded=False,
      subject_host_calls=0,privileged_subject_operations=0,guest_executions=0,
      compilers={"synthetic":True},qualifications={"synthetic":True},
      stack=dict(status="PASS",fixed_stack_bytes=65536,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,external_call_return_bytes=8,
        all_declared_export_analyses_attempted=True,all_declared_complete_export_graphs_analyzed=True,
        exports={name:dict(complete_graph_analyzed=True,status="PASS",policy_passed=True,
          export_stack_bytes=20472,required_stack_bytes=65536) for name in ci.EXPECTED_EXPORTS},
        declared_export_count=11,complete_export_count=11,export_analysis_attempts=11,
        analysis_failures={},policy_failures={},required_stack_bytes=65536,resident_fit_proved=False),
      synthetic=True)
    tools=dict(status="PASS",new_bootstraps=0,compilers=graph["compilers"],qualifications=graph["qualifications"])
    return dict(source=source,tools=tools,graph=graph,native=native,saved=saved),rows

def write_synthetic_reports(output,reports):
    for name in reports:(output/name).mkdir(exist_ok=True)
    for name,mode in (("tests/synthetic-model",0o644),("tools/synthetic-graph",0o755)):
        snapshot=output/"graph"/"inputs"/name
        snapshot.parent.mkdir(parents=True,exist_ok=True);snapshot.write_bytes(b"x");snapshot.chmod(mode)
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
          ["author","author-controls","dispatch-model-controls","ci-controls","source","restore","build","native","saved"])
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

    def test_workflow_basis_and_static_complete_inputs(self):
        workflow=(ROOT/ci.WORKFLOW).read_bytes()
        self.assertEqual(ci.git_blob(workflow),ci.ORIGINAL_WORKFLOW_GIT)
        self.assertNotIn(b"workflow_dispatch:",workflow)
        self.assertIn(b"cancel-in-progress: false",workflow)
        self.assertIn(b"--archive-only",workflow)
        paths={p.relative_to(ROOT).as_posix() for p in ci.input_paths()}
        self.assertTrue(set(ci.REQUIRED_HOST_INPUTS)<=paths)
        self.assertTrue(ci.literal_model_inputs(ROOT/ci.RUNNER)<=paths)
        self.assertTrue({p.relative_to(ROOT).as_posix() for p in ci.graph_module().source_paths()}<=paths)
        for name in ("test_ext2_regular_fd_read_dispatch_v1_enumeration",
                     "test_ext2_regular_read_owner_v1_enumeration"):
            self.assertNotIn(name,sys.modules)
        self.assertIn(ci.MODEL_TEST,paths)
        self.assertIn(ci.SELF,paths);self.assertIn(ci.SOURCE_TEST,paths)

    def test_literal_declarations_cover_all_augments_without_import(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/"not_imported.py"
            positive=("raise RuntimeError('must never execute')\n"
              "MODEL_INPUTS=('src/one.hepta',)\n"
              "MODEL_INPUTS+=('compatibility/two.json',)\n"
              "MODEL_PINS={'tests/three.py':(1,'digest')}\n"
              "MODEL_PINS.update({'docs/four.md':(2,'other')})\n")
            path.write_text(positive)
            self.assertEqual(ci.literal_model_inputs(path),
              {'src/one.hepta','compatibility/two.json','tests/three.py','docs/four.md'})
            malformed=[
              positive.replace("MODEL_INPUTS+=", "MODEL_INPUTS|="),
              positive.replace("('compatibility/two.json',)", "dynamic_paths()"),
              positive.replace("MODEL_PINS.update", "MODEL_PINS.setdefault"),
              positive+"MODEL_PINS.update({'tests/three.py':(1,'digest')})\n",
              positive.replace("'src/one.hepta'", "'../escape'"),
              positive.replace("MODEL_INPUTS=('src/one.hepta',)", "MODEL_INPUTS:tuple=('src/one.hepta',)")]
            for source in malformed:
                path.write_text(source)
                with self.assertRaises((AssertionError,ValueError)):
                    ci.literal_model_inputs(path)

    def test_missing_pure_cases_and_ancestor_inputs_are_rejected(self):
        original=(ROOT/ci.RUNNER).read_text()
        class StaticBuilder:
            def source_paths(self):raise AssertionError("closure must not run after a missing prerequisite")
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/"observer.py"
            for missing in ci.REQUIRED_HOST_INPUTS:
                self.assertIn(missing,original)
                path.write_text(original.replace(missing,"tests/synthetic-missing-prerequisite.py"))
                with mock.patch.object(ci,"RUNNER",str(path)),mock.patch.object(ci,"graph_module",return_value=StaticBuilder()):
                    with self.assertRaisesRegex(AssertionError,"Host observer dependency omitted"):
                        ci.input_paths()

    def test_original_process_restore_and_source_functions_are_unchanged(self):
        original=(ROOT/ci.ORIGINAL_DRIVER).read_bytes()
        self.assertEqual(ci.git_blob(original),ci.ORIGINAL_DRIVER_GIT)
        self.assertEqual(ci.git_blob((ROOT/ci.ORIGINAL_TESTS).read_bytes()),ci.ORIGINAL_TESTS_GIT)
        def definitions(raw):
            text=raw.decode()
            return {node.name:ast.get_source_segment(text,node) for node in ast.parse(text).body
                    if isinstance(node,ast.FunctionDef)}
        before=definitions(original);after=definitions((ROOT/ci.SELF).read_bytes())
        for name in ("sha","git_blob","identity","save","require_fresh_output","no_execution",
                     "validated_members","restore_tools","snapshot_sources","verify_sources",
                     "run_stage","source_report_matches","git_binding","main"):
            self.assertEqual(before[name],after[name],name)

    def test_make_saved_is_independent(self):
        make=(ROOT/ci.MAKE).read_text()
        start=make.index("verify-ext2-regular-fd-read-dispatch-v1-saved:\n")
        saved=make[start:]
        self.assertIn("--verify-only",saved)
        self.assertNotIn("--graph-report",saved)
        self.assertNotIn("--core-compiler",saved)
        self.assertIn("REGFD_READ_V1_CORE_COMPILER ?=\n",make)
        self.assertIn("-I -S -B",saved)
        self.assertIn("include "+ci.MAKE,(ROOT/"Makefile").read_text())


    def test_report_shapes_accept_source_only_subset(self):
        with tempfile.TemporaryDirectory() as name:
            output=Path(name);reports,rows=synthetic_reports(output)
            write_synthetic_reports(output,reports)
            result=ci.validate_reports(output,rows)
            self.assertEqual(result["new_subject_host_calls"],1804)
            self.assertEqual(result["retained_native_lifecycle_calls"],539)
            self.assertEqual(result["model_established_isolated_calls"],1265)
            self.assertEqual(result["retained_flow_cohorts"],
              {"directory":[11,401],"regular":[2,42],"seek":[2,48],"read":[2,48]})
            self.assertEqual(result["direct_standalone_read_entry_calls"],0)
            self.assertEqual(result["saved_new_subject_calls"],0)
            self.assertLess(set(reports["source"]["source_inputs"]),set(reports["native"]["source_inputs"]))

    def test_graph_sources_accept_real_schema_and_saved_modes(self):
        with tempfile.TemporaryDirectory() as name:
            output=Path(name);reports,rows=synthetic_reports(output)
            write_synthetic_reports(output,reports)
            graph=reports["graph"]["source_inputs"];native=reports["native"]["source_inputs"]
            self.assertFalse(all(native[name]==row for name,row in graph.items()))
            self.assertEqual({row["mode"] for row in native.values()},{0o644,0o755})
            ci.graph_source_rows_match(graph,native,output/"graph"/"inputs")
            self.assertEqual(ci.validate_reports(output,rows)["new_subject_host_calls"],1804)

    def test_graph_sources_refuse_identity_mode_and_snapshot_drift(self):
        def missing_snapshot(graph,native,root):
            (root/"tests/synthetic-model").unlink()
        def changed_snapshot(graph,native,root):
            (root/"tests/synthetic-model").write_bytes(b"y")
        def changed_mode(graph,native,root):
            (root/"tests/synthetic-model").chmod(0o600)
        def linked_snapshot(graph,native,root):
            path=root/"tests/synthetic-model";path.unlink()
            path.symlink_to(root/"tools/synthetic-graph")
        cases=[
          ("graph-path",lambda g,n,r:g["tests/synthetic-model"].update(path="/wrong/source")),
          ("graph-bytes",lambda g,n,r:g["tests/synthetic-model"].update(bytes=2)),
          ("graph-sha256",lambda g,n,r:g["tests/synthetic-model"].update(sha256="0"*64)),
          ("native-path",lambda g,n,r:n["tests/synthetic-model"].update(path="/wrong/source")),
          ("native-mode",lambda g,n,r:n["tests/synthetic-model"].update(mode=0o600)),
          ("missing-native-mode",lambda g,n,r:n["tests/synthetic-model"].pop("mode")),
          ("extra-graph-field",lambda g,n,r:g["tests/synthetic-model"].update(mode=0o644)),
          ("missing-native-row",lambda g,n,r:n.pop("tests/synthetic-model")),
          ("snapshot-missing",missing_snapshot),("snapshot-bytes",changed_snapshot),
          ("snapshot-mode",changed_mode),("snapshot-symlink",linked_snapshot)]
        for label,change in cases:
            with self.subTest(case=label),tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                write_synthetic_reports(output,reports)
                graph=reports["graph"]["source_inputs"];native=reports["native"]["source_inputs"]
                root=output/"graph"/"inputs";change(graph,native,root)
                with self.assertRaises((AssertionError,FileNotFoundError)):
                    ci.graph_source_rows_match(graph,native,root)

    def test_report_shapes_keep_shared_source_identity_binding(self):
        for field,value in (("path","/wrong/shared-source"),("bytes",2),("sha256","0"*64)):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                for phase in ("source","graph","native","saved"):
                    reports[phase]["source_inputs"]["tests/synthetic-model"][field]=value
                write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_report_shapes_refuse_old_graph_and_raised_budget(self):
        changes=[
          lambda r:r["graph"].update(schema="heptakernel.ext2-regular-read-owner-v1-enumeration-native.v1"),
          lambda r:r["graph"]["binding"]["composition"].update(records=17,relocations=6,metadata_bytes=5664),
          lambda r:r["graph"]["binding"].update(read_dispatcher_connection_declared=False),
          lambda r:r["graph"]["binding"].update(retained_read_provider_export="other_provider"),
          lambda r:r["graph"]["binding"].update(read_provider_external_imports=["unexpected"]),
          lambda r:r["graph"]["stack"].update(fixed_stack_bytes=73728),
          lambda r:r["graph"]["stack"].update(required_stack_bytes=65537),
          lambda r:r["graph"]["stack"].update(analysis_failures={"native_ext2_dir_owned_probe":"missing analysis"}),
          lambda r:r["graph"]["stack"]["exports"]["native_ext2_dir_owned_replay"].update(required_stack_bytes=65535),
          lambda r:r["graph"].update(actual_hia_compiler_processes=13)]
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
          lambda r:r["native"]["calls"].update(returned=1803),
          lambda r:r["saved"].update(new_library_loads=1),
          lambda r:r["saved"]["replay"].update(original_returns=1803),
          lambda r:r["saved"]["source_inputs"].pop("tools/synthetic-graph"),
          lambda r:r["source"]["source_audit"].update(read_paths=[]),
          old_requirements,fake_source_equality]
        for change in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output);change(reports)
                write_synthetic_reports(output,reports)
                with self.assertRaises((AssertionError,KeyError)):ci.validate_reports(output,rows)

    def test_old_509_or_1669_reports_cannot_claim_1804(self):
        for count in (509,1669):
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                for phase in ("source","native","saved"):
                    reports[phase]["model"]["total_model_calls"]=count
                reports["native"]["calls"].update(attempted=count,returned=count)
                reports["saved"]["replay"]["original_returns"]=count
                write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_four_flow_cohorts_have_distinct_contracts(self):
        def replace_all_model_summary(reports,index,**change):
            for phase in ("source","native","saved"):
                reports[phase]["model"]["retained_flows"][index].update(change)
            reports["native"]["lifecycle"][index]["final_model"].update(change)
        def generic_walk(reports):
            replace_all_model_summary(reports,15,complete_shared_directory_walk=True)
            reports["native"]["lifecycle"][15]["complete_shared_directory_walk"]=True
        def erase_fresh(reports):
            replace_all_model_summary(reports,13,protocol_remains_fresh=False)
        def lose_directory_walk(reports):
            replace_all_model_summary(reports,0,complete_shared_directory_walk=False)
            reports["native"]["lifecycle"][0]["complete_shared_directory_walk"]=False
        def incorrect_read_setup(reports):
            replace_all_model_summary(reports,15,old_owner_setup_calls=15)
        changes=[generic_walk,erase_fresh,lose_directory_walk,incorrect_read_setup,
          lambda r:r["native"]["lifecycle"][15].update(name="regular-lifecycle/not-read")]
        for change in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output);change(reports)
                write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_read_routing_and_old_setup_patch_contract_are_exact(self):
        changes=[
          dict(request_patch_contract="INIT none; all calls 0:8+24:56"),
          dict(request_patch_contract="INIT none; original read/pread 0:8+24:48; old setup 0:8+24:48"),
          dict(dispatcher_operation="native_ext2_regular_read_owner_v1"),
          dict(standalone_read_subject_entry_calls=23),
          dict(original_read_steps_through_dispatch=25,old_owner_setup_calls_in_read_flows=23),
          dict(read_view_indices=[0,1,2]),
          dict(standalone_ancestor_observer_imported=True)]
        for change in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                for phase in ("source","native","saved"):
                    reports[phase]["oracle_binding"]["regular_owner_model_contract"].update(change)
                write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_guest_privileged_or_extra_subject_execution_is_rejected(self):
        changes=[]
        for phase in ("source","native","saved"):
            for field in ("guest_executions","privileged_calls","new_hia_compiles","new_gate_calls"):
                changes.append((phase,field))
        for phase,field in changes:
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                reports[phase][field]=1;write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)
        for field in ("subject_host_calls","privileged_subject_operations","guest_executions"):
            with tempfile.TemporaryDirectory() as name:
                output=Path(name);reports,rows=synthetic_reports(output)
                reports["graph"][field]=1;write_synthetic_reports(output,reports)
                with self.assertRaises(AssertionError):ci.validate_reports(output,rows)

    def test_static_toolchain_source_and_command_scope(self):
        self.assertEqual(ci.TOOL_FILES,43)
        self.assertEqual(ci.CAPSULE_GIT,"80b0ef4362e58cc75be8f16df94a1372619813a6")
        self.assertEqual(ci.MANIFEST_GIT,"92bbe207a968bea69c968d68a54f0bc8a2675d80")
        self.assertEqual(sum(ci.STAGE_TIMEOUTS.values()),5760)
        self.assertEqual(sum(ci.STAGE_TIMEOUTS.values())+6*60,6120)
        self.assertLess(90*60,6120)
        for label,argv in ci.command_plan(Path("/synthetic-not-executed")):
            self.assertNotIn("--verify-only",argv if label!="saved" else [])
            self.assertFalse(any("qemu" in part or "bootstrap_hia" in part for part in argv))

if __name__=="__main__":
    unittest.main()
