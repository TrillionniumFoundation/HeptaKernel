#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure file/data contracts for independent fresh120 saved admission."""
from __future__ import annotations
import ast
import copy
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import check_saved_disk_init_prepared_runtime120_v1 as saved


class DataShapes(unittest.TestCase):
    def test_recursive_integer_key_round_trip(self):
        saved.equal({4:{9:("value",True,False,None)}},{"4":{"9":["value",True,False,None]}},"shape")
    def test_key_collision_rejected(self):
        with self.assertRaisesRegex(AssertionError,"collision"): saved.encoded({1:"a","1":"b"})
    def test_bool_is_not_integer(self):
        for a,b in ((True,1),(False,0),({"x":True},{"x":1})):
            with self.subTest(a=a,b=b),self.assertRaises(AssertionError): saved.equal(a,b,"different")
    def test_nonfinite_rejected(self):
        for raw in ('NaN','Infinity','-Infinity'):
            with self.subTest(raw=raw),self.assertRaises(AssertionError): saved.loads(raw)
        with self.assertRaises(AssertionError): saved.encoded(float("nan"))
    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(AssertionError,"Duplicate"): saved.loads('{"a":1,"a":2}')
    def test_non_json_keys_rejected(self):
        for key in (True,1.5,None,("x",)):
            with self.subTest(key=key),self.assertRaises(AssertionError): saved.shape({key:0})
    def test_relative_path_roles(self):
        for name in ("/a","a/../b","../a","a//b","./a",""):
            with self.subTest(name=name),self.assertRaises(AssertionError): saved.safe_relative(name)
        self.assertEqual(saved.safe_relative("a/b").as_posix(),"a/b")


class Files(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.directory=Path(self.temporary.name).resolve()
        self.original=self.directory/"original.o"
        self.original.write_bytes(b"\x7fELF"+bytes(range(64)))
    def test_complete_original_bytes_match(self):
        saved.complete_compiler_output(saved.identity(self.original),self.original.read_bytes())
    def test_updated_stdout_identity_does_not_admit_changed_body(self):
        output=self.directory/"compile.stdout"
        changed=bytearray(self.original.read_bytes());changed[37]^=0x40;output.write_bytes(changed)
        updated=saved.identity(output); saved.checked(updated)
        with self.assertRaisesRegex(AssertionError,"complete original"):
            saved.complete_compiler_output(saved.identity(self.original),saved.checked(updated).read_bytes())
    def test_full_extent_includes_tail(self):
        for raw in (self.original.read_bytes()[:-1],self.original.read_bytes()+b"\0"):
            with self.subTest(size=len(raw)),self.assertRaises(AssertionError):
                saved.complete_compiler_output(saved.identity(self.original),raw)
    def test_stale_identity_rejected(self):
        identity=saved.identity(self.original);self.original.write_bytes(b"\x7fELF"+bytes(64))
        with self.assertRaises(AssertionError): saved.checked(identity)
    def test_identity_integer_boolean_confusion_rejected(self):
        row=saved.identity(self.original);row["bytes"]=True
        with self.assertRaises(AssertionError): saved.checked(row)
    def test_identity_extra_fields_rejected(self):
        row=saved.identity(self.original);row["trusted"]=True
        with self.assertRaises(AssertionError): saved.checked(row)
    def test_symlink_rejected(self):
        link=self.directory/"link";link.symlink_to(self.original)
        with self.assertRaises(AssertionError): saved.identity(link)
    def test_hardlink_rejected(self):
        other=self.directory/"other";os.link(self.original,other)
        with self.assertRaises(AssertionError): saved.identity(other)
    def test_full_inventory_rejects_unaccounted_empty_directory(self):
        (self.directory/"extra").mkdir()
        with self.assertRaisesRegex(AssertionError,"directory"): saved.file_inventory(self.directory)
    def test_full_inventory_rejects_link(self):
        (self.directory/"extra").symlink_to(self.original)
        with self.assertRaisesRegex(AssertionError,"special"): saved.file_inventory(self.directory)
    def test_inventory_keeps_all_non_report_files(self):
        (self.directory/"report.json").write_text("{}")
        (self.directory/"nested").mkdir();(self.directory/"nested"/"receipt.json").write_text("{}")
        self.assertEqual(set(saved.file_inventory(self.directory)),{"original.o","nested/receipt.json"})


class CommandRoles(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.directory=Path(self.temporary.name).resolve()
        (self.directory/"compile.stdout").write_bytes(b"\x7fELFpayload")
        (self.directory/"compile.stderr").write_bytes(b"")
        self.value=dict(schema=saved.BUILD_SCHEMA+".command",name="compile",argv=["/compiler"],
            cwd=str(saved.ROOT),empty_path=True,timeout_seconds=300,pass_fds=[],
            stdin=dict(bytes=7,sha256=saved.sha(b"source\n")),completed=True,returncode=0,timed_out=False,
            duration_monotonic_ns=1,stdout=saved.identity(self.directory/"compile.stdout"),
            stderr=saved.identity(self.directory/"compile.stderr"))
    def check(self):
        path=self.directory/"compile.command.json";saved.save(path,self.value)
        return saved.command_receipt(saved.identity(path),self.directory,"compile",["/compiler"],
            stdin=dict(bytes=7,sha256=saved.sha(b"source\n")),compiler=True)
    def test_complete_command_and_streams(self):
        _,stdout=self.check();self.assertEqual(stdout,b"\x7fELFpayload")
    def test_updated_receipt_cannot_change_argv(self):
        self.value["argv"]=["/compiler","--candidate"]
        with self.assertRaisesRegex(AssertionError,"contract"):self.check()
    def test_updated_receipt_cannot_change_stdin(self):
        self.value["stdin"]["sha256"]=saved.sha(b"other\n")
        with self.assertRaises(AssertionError):self.check()
    def test_success_and_empty_path_are_strict_booleans(self):
        for field,value in (("completed",1),("empty_path",1),("timed_out",0)):
            before=copy.deepcopy(self.value);self.value[field]=value
            with self.subTest(field=field),self.assertRaises(AssertionError):self.check()
            self.value=before
    def test_failed_command_cannot_claim_success(self):
        self.value["returncode"]=1
        with self.assertRaises(AssertionError):self.check()
    def test_stream_role_cannot_be_swapped_with_updated_hash(self):
        alternate=self.directory/"alternate.stdout";alternate.write_bytes(b"\x7fELFpayload")
        self.value["stdout"]=saved.identity(alternate)
        with self.assertRaisesRegex(AssertionError,"fixed role"):self.check()
    def test_updated_stderr_identity_still_rejects_diagnostics(self):
        (self.directory/"compile.stderr").write_bytes(b"warning")
        self.value["stderr"]=saved.identity(self.directory/"compile.stderr")
        with self.assertRaisesRegex(AssertionError,"diagnostics"):self.check()
    def test_invalid_duration_rejected(self):
        for value in (True,-1,1.5):
            self.value["duration_monotonic_ns"]=value
            with self.subTest(value=value),self.assertRaises(AssertionError):self.check()


class GateOutput(unittest.TestCase):
    def setUp(self):
        self.answer=bytearray(256);self.answer[:8]=b"HIALVO01"
        struct.pack_into("<3Q",self.answer,8,3,7,2)
        struct.pack_into("<3Q",self.answer,32,1,2,0)
        self.workspace=bytes(65536);self.indexes=[5,8,12]
        self.edges=[dict(caller=5,provider=8),dict(caller=5,provider=12)]
    def check(self):
        return saved.gate_answer(bytes(self.answer),self.workspace,self.indexes,7,2,self.edges,256)
    def test_topological_output(self): self.assertEqual(self.check(),[1,2,0])
    def test_updated_output_hash_cannot_hide_wrong_count(self):
        struct.pack_into("<Q",self.answer,16,8)
        with self.assertRaisesRegex(AssertionError,"count"):self.check()
    def test_complete_u64_fields_not_low32(self):
        struct.pack_into("<Q",self.answer,8,3+(1<<32))
        with self.assertRaisesRegex(AssertionError,"count"):self.check()
    def test_duplicate_order_rejected(self):
        struct.pack_into("<Q",self.answer,32,2)
        with self.assertRaisesRegex(AssertionError,"order"):self.check()
    def test_out_of_range_order_rejected(self):
        struct.pack_into("<Q",self.answer,32,3)
        with self.assertRaisesRegex(AssertionError,"order"):self.check()
    def test_dependency_reversal_rejected(self):
        struct.pack_into("<3Q",self.answer,32,0,1,2)
        with self.assertRaisesRegex(AssertionError,"dependency"):self.check()
    def test_absent_provider_rejected(self):
        self.edges.append(dict(caller=8,provider=19))
        with self.assertRaisesRegex(AssertionError,"dependency"):self.check()
    def test_complete_output_tail_preserved(self):
        self.answer[-1]=1
        with self.assertRaisesRegex(AssertionError,"tail"):self.check()
    def test_workspace_extent_rejected(self):
        self.workspace=self.workspace[:-1]
        with self.assertRaisesRegex(AssertionError,"extent"):self.check()
    def test_magic_rejected(self):
        self.answer[0]^=1
        with self.assertRaisesRegex(AssertionError,"extent"):self.check()


class ExecutionScope(unittest.TestCase):
    def setUp(self):
        self.output=Path("/evidence")
        self.original=dict(compiled_objects=[dict(compiler=dict(path="/subject")) for _ in range(120)],
            qualified_profiles=dict(compilers=dict(core=dict(path="/core"))),
            tools=dict(python=dict(path="/python"),ld=dict(path="/ld"),nm=dict(path="/nm"),
                       objdump=dict(path="/objdump"),readelf=dict(path="/readelf")),
            ordinary_admission=dict(groups=[dict(exported="anchor"+str(i), indexes=list(range(32)) if i<3 else [0]) for i in range(4)]),
            source_inputs={name:saved.identity(ROOT/name) for name in
                ("tests/hia_link_scalar_support.py","tests/hia_link_views_support.py","tests/test_hia_link_scalar.py")})
        self.trace=[dict(argv=["/subject"],cwd=str(saved.ROOT),empty_path=True) for _ in range(120)]
        self.trace += [dict(argv=["/core"],cwd=None,empty_path=True) for _ in range(4)]
        self.trace += [dict(argv=["ld","-shared"],cwd=None,empty_path=False)]
        self.libraries=[]
        def site(relative,line,function):
            return dict(source=self.original["source_inputs"][relative],line=line,function=function)
        loader=site("tests/hia_link_scalar_support.py",164,"load_gate")
        observer=site("tests/test_hia_link_scalar.py",80,"observe_generic")
        views=site("tests/hia_link_views_support.py",111,"GuardedView.__init__")
        scalar=site("tests/hia_link_scalar_support.py",133,"gate_call")
        for i in range(4):
            self.libraries.append(dict(requested_library="/evidence/ordinary-admission/group-"+str(i)+"/gate.so",**loader))
            self.libraries.extend(dict(requested_library=None,**guard) for guard in ([views]*3 if i<3 else [scalar]))
            self.libraries.append(dict(requested_library="/evidence/ordinary-admission/group-"+str(i)+"/linked/anchor"+str(i)+".so",**observer))
    def check(self):return saved.trace_counts(self.trace,self.libraries,self.original,self.output)
    def test_actual_counts_include_all_124_compilers(self):
        self.assertEqual(self.check(),dict(explicit_process_launches=125,hia_compiler_invocations=124,ctypes_dlopen_events=18,native_file_library_loads=8,current_process_library_requests=10))
    def test_missing_gate_compiler_cannot_be_counted(self):
        self.trace.pop(123)
        with self.assertRaisesRegex(AssertionError,"histogram"):self.check()
    def test_extra_subject_compiler_cannot_be_hidden(self):
        self.trace.append(copy.deepcopy(self.trace[0]))
        with self.assertRaisesRegex(AssertionError,"histogram"):self.check()
    def test_unknown_executable_rejected(self):
        self.trace.append(dict(argv=["/unreviewed"],cwd=None,empty_path=False))
        with self.assertRaisesRegex(AssertionError,"Unexpected executable"):self.check()
    def test_nonempty_compiler_path_rejected(self):
        self.trace[0]["empty_path"]=False
        with self.assertRaisesRegex(AssertionError,"empty PATH"):self.check()
    def test_candidate_compiler_argument_rejected(self):
        self.trace[0]["argv"].append("--candidate")
        with self.assertRaises(AssertionError):self.check()
    def test_extra_native_library_rejected(self):
        self.libraries.append("/unreviewed.so")
        with self.assertRaisesRegex(AssertionError,"library"):self.check()
    def test_current_process_requests_cannot_be_filtered_out(self):
        self.libraries=[row for row in self.libraries if row["requested_library"] is not None]
        with self.assertRaisesRegex(AssertionError,"library request"):self.check()
    def test_extra_current_process_request_rejected(self):
        self.libraries.append(copy.deepcopy(self.libraries[1]))
        with self.assertRaisesRegex(AssertionError,"library request"):self.check()
    def test_file_request_cannot_be_replaced_by_current_process(self):
        self.libraries[0]["requested_library"]=None
        with self.assertRaisesRegex(AssertionError,"library request"):self.check()
    def test_unreviewed_source_location_rejected(self):
        for field,value in (("line",112),("line",True),("function","linked"),
                            ("source",saved.identity(ROOT/"tests/test_saved_disk_init_prepared_runtime120_v1.py"))):
            before=copy.deepcopy(self.libraries);self.libraries[1][field]=value
            with self.subTest(field=field,value=value),self.assertRaisesRegex(AssertionError,"library request"):self.check()
            self.libraries=before
    def test_bound_ast_distinguishes_current_process_from_file_loader(self):
        with self.assertRaisesRegex(AssertionError,"source call contract"):
            saved.library_source_site(self.original,"tests/hia_link_scalar_support.py","load_gate",True)
    def test_capture_records_current_process_without_loading_it(self):
        event=saved.capture_library_request(None)
        self.assertIsNone(event["requested_library"])
        self.assertEqual(event["source"],saved.identity(ROOT/"tests/test_saved_disk_init_prepared_runtime120_v1.py"))
        self.assertEqual(event["function"],"ExecutionScope.test_capture_records_current_process_without_loading_it")
    def test_original_admission_is_not_mutated_when_rebasing_paths(self):
        original=dict(groups=[dict(group=0,exported="test",linked=dict(path="/old"))])
        result=saved.normalize_admission_paths(original,Path("/fresh"))
        self.assertEqual(original["groups"][0]["linked"]["path"],"/old")
        self.assertEqual(result["groups"][0]["linked"]["path"],"/fresh/group-0/linked/test.so")


class IsolationAndScope(unittest.TestCase):
    def valid_report(self):
        return dict(schema=saved.SCHEMA,status="PASS",execution_counts=saved.scope_counts(),
            source_based_recompilation=True,actual_native_gate_reexecution=True,
            complete_original_commands_and_artifacts_read=True,complete_original_strong_proofs_reexecuted=True,
            runtime_qualified=False,default_runtime_adopted=False,original_build_reports_rewritten=False,
            original_source_files_modified=False,old_missing_builders_restored=False,
            historical_full_build_reader_reexecuted=False,full_linux_acceptance="HOLD",duration_monotonic_ns=0)
    def test_finite_actual_scope(self):saved.final_scope(self.valid_report())
    def test_scope_rejects_integer_flags(self):
        for key,value in self.valid_report().items():
            if type(value) is bool:
                report=self.valid_report();report[key]=int(value)
                with self.subTest(key=key),self.assertRaises(AssertionError):saved.final_scope(report)
    def test_cannot_claim_124_compiles_as_zero(self):
        report=self.valid_report();report["execution_counts"]["hia_compiler_invocations"]=0
        with self.assertRaises(AssertionError):saved.final_scope(report)
    def test_scope_does_not_claim_guest_qualification(self):
        report=self.valid_report();report["runtime_qualified"]=True
        with self.assertRaises(AssertionError):saved.final_scope(report)
    def test_data_audit_refuses_execution_events(self):
        for event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn",
                      "ctypes.dlopen","ctypes.dlsym","ctypes.call_function","os.fork"):
            with self.subTest(event=event),self.assertRaises(AssertionError):saved.no_execution(event,())
    def test_data_audit_refuses_write_flags(self):
        for flags in (os.O_WRONLY,os.O_RDWR,os.O_CREAT,os.O_TRUNC,os.O_APPEND):
            with self.subTest(flags=flags),self.assertRaises(AssertionError):
                saved.no_execution("open",("/data",None,flags))
        saved.no_execution("open",("/data","r",os.O_RDONLY))
    def test_isolated_worker_has_no_module_file_source_pollution(self):
        script=saved.worker_source("data","/build/report.json",None)
        tree=ast.parse(script)
        root=[node for node in tree.body if isinstance(node,ast.Assign) and
              any(isinstance(target,ast.Name) and target.id=="ROOT" for target in node.targets)][0]
        self.assertEqual(ast.literal_eval(root.value.args[0]),str(saved.ROOT))
        last=tree.body[-1].value
        self.assertEqual(last.func.id,"worker_entry")
        self.assertEqual([ast.literal_eval(arg) for arg in last.args],["data","/build/report.json",None])
    def test_failed_data_worker_never_returns_pass(self):
        result=type("Result",(),dict(returncode=1,stdout=b'{"status":"PASS"}',stderr=b"blocked"))()
        with mock.patch.object(saved.subprocess,"run",return_value=result):
            with self.assertRaisesRegex(AssertionError,"blocked"):saved.data_worker("/build/report.json")
    def test_data_worker_rejects_ambiguous_json(self):
        result=type("Result",(),dict(returncode=0,stdout=b'{"x":0,"x":1}',stderr=b""))()
        with mock.patch.object(saved.subprocess,"run",return_value=result):
            with self.assertRaisesRegex(AssertionError,"Duplicate"):saved.data_worker("/build/report.json")


if __name__=="__main__":unittest.main()
