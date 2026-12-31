#!/usr/bin/env python3
"""New synthetic graph and fixed saved-record contracts, never subject execution.
Startup ctypes process-image handles precede these mocks and must be recorded by
the pre-import outer audit; they are not qualification or target-library loads.
"""
import argparse
import copy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tests"))
import x86_vfs_poll_zero_v1_dispatch_stack_context as context
FIXTURES=None

def graph():
    return [
        {"start":100,"name":"entry","bytes":80,
         "calls":[{"address":104,"target":200,"caller_debt":16,"bound":80}]},
        {"start":200,"name":"router","bytes":56,
         "calls":[{"address":204,"target":300,"caller_debt":8,"bound":56}]},
        {"start":300,"name":"leaf","bytes":40,"calls":[]}]

class NoExecution(unittest.TestCase):
    def setUp(self):
        self.guards=[]
        for owner,name in ((context.original,"build"),(context.original,"LinkedLibrary"),
            (context.original.native,"build"),(context.original.native,"reconstruct_stack"),
            (context.original.C,"CDLL"),(context.original.C,"PyDLL"),
            (context.original.subprocess,"Popen"),(os,"system")):
            item=mock.patch.object(owner,name,side_effect=AssertionError("Forbidden execution: "+name))
            item.start();self.guards.append(item)
        self.addCleanup(lambda:[item.stop() for item in reversed(self.guards)])

class GraphContracts(NoExecution):
    def test_01_hand_composed_growth(self):
        result=context.propagated_bounds(graph(),200,72)
        self.assertEqual(result["values"],{300:40,200:72,100:96})
        self.assertEqual([r["delta"] for r in result["changed"]],[16,16])
        self.assertEqual((result["nodes"],result["edges"],result["max_nested_replacements"]),(3,2,1))
    def test_02_zero_growth(self):
        result=context.propagated_bounds(graph(),200,56)
        self.assertEqual(result["changed"],[])
        self.assertEqual(result["values"][100],80)
    def test_03_sibling_peak(self):
        rows=graph();rows[0]["bytes"]=200
        rows.append({"start":400,"name":"other","bytes":176,"calls":[]})
        rows[0]["calls"].append({"address":120,"target":400,"caller_debt":16,"bound":200})
        result=context.propagated_bounds(rows,200,72)
        self.assertEqual(result["values"][100],200)
        self.assertEqual([r["start"] for r in result["changed"]],[200])
    def test_04_sequential_calls_are_not_added_as_depth(self):
        rows=graph();rows[0]["calls"].append({"address":120,"target":200,"caller_debt":16,"bound":80})
        result=context.propagated_bounds(rows,200,72)
        self.assertEqual((result["values"][100],result["max_nested_replacements"],result["edges"]),(96,1,3))
    def test_05_unrelated_node_unchanged(self):
        rows=graph()+[{"start":400,"name":"unrelated","bytes":111,"calls":[]}]
        self.assertEqual(context.propagated_bounds(rows,200,72)["values"][400],111)
    def test_06_exact_integer_replacement(self):
        for value in (True,False,72.0,"72",None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):context.propagated_bounds(graph(),200,value)
        for value in (True,200.0,"200",None):
            with self.subTest(address=value):
                with self.assertRaises(ValueError):context.propagated_bounds(graph(),value,72)
    def test_07_exact_integer_edges(self):
        for field in ("address","target","caller_debt","bound"):
            for value in (True,8.0,"8"):
                rows=graph();rows[0]["calls"][0][field]=value
                with self.subTest(field=field,value=value):
                    with self.assertRaises(ValueError):context.propagated_bounds(rows,200,72)
    def test_08_duplicate_and_missing_nodes(self):
        with self.assertRaises(ValueError):context.propagated_bounds(graph()+[copy.deepcopy(graph()[1])],200,72)
        with self.assertRaises(ValueError):context.propagated_bounds(graph()[:2],200,72)
    def test_09_edge_arithmetic_and_parent_capacity(self):
        rows=graph();rows[0]["calls"][0]["bound"]=79
        with self.assertRaises(ValueError):context.propagated_bounds(rows,200,72)
        rows=graph();rows[0]["bytes"]=79
        with self.assertRaises(ValueError):context.propagated_bounds(rows,200,72)
    def test_10_cycle_and_negative_growth(self):
        rows=graph();rows[2]["calls"]=[{"address":304,"target":200,"caller_debt":0,"bound":64}]
        with self.assertRaises(ValueError):context.propagated_bounds(rows,200,72)
        with self.assertRaises(ValueError):context.propagated_bounds(graph(),200,55)
    def test_11_graph_not_mutated(self):
        rows=graph();before=copy.deepcopy(rows)
        context.propagated_bounds(rows,200,72)
        self.assertEqual(rows,before)
    def test_12_json_exactness_and_full_integer(self):
        self.assertFalse(context.exact({"n":1},{"n":True}))
        self.assertFalse(context.exact({"n":1},{"n":1.0}))
        raw=b'{"x":18446603336223487992}'
        self.assertEqual(context.strict(raw)["x"],18446603336223487992)
        self.assertEqual(context.canonical(context.strict(raw)),raw)
        for bad in (b'{"a":1,"a":2}',b'{"x":NaN}',b'{"x":Infinity}'):
            with self.subTest(raw=bad):
                with self.assertRaises(ValueError):context.strict(bad)
    def test_13_fixed_evidence_and_policy(self):
        self.assertEqual((context.RAW_ANALYZER_LIMIT,context.CAPACITY,context.MULTIPLE,context.RESERVE),(65536,262144,3,4096))
        self.assertEqual((context.EXPECTED_BASE_BODY,context.EXPECTED_NEW_BODY,context.EXPECTED_MAXIMUM,context.EXPECTED_REQUIRED),(28568,28840,56464,173488))
        self.assertEqual(set(context.PINS),{"failed_build","diagnostic","runtime104_extract"})
        self.assertEqual(context.PINS["failed_build"][2],"8ff0b02d49a392d3157783b607c59bfb1d0a2ad9")
        self.assertEqual(context.PINS["diagnostic"][2],"5fb949f04f9d62847530354b7ae2ed340447a606")
        self.assertEqual(context.PINS["runtime104_extract"][2],"3e82fd862f3d96bbf22b2a169470ee221f1dfe05")
    def test_14_ordinary_file_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"sample.json";data=b'{"synthetic":true}\n'
            path.write_bytes(data);path.chmod(0o640)
            git=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
            raw,row=context.bound_read(path,(len(data),hashlib.sha256(data).hexdigest(),git))
            self.assertEqual((raw,row["mode"]),(data,0o640))
            with self.assertRaises(ValueError):context.bound_read(path,(len(data)+1,hashlib.sha256(data).hexdigest(),git))
    def test_15_symlink_and_relative_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"regular";path.write_bytes(b"x")
            link=Path(directory)/"link";link.symlink_to(path)
            with self.assertRaises(OSError):context.bound_read(link)
        with self.assertRaises(ValueError):context.bound_read(Path("relative"))

class SavedBindingContracts(NoExecution):
    def setUp(self):
        super().setUp()
        if FIXTURES is None:self.fail("Supply all three exact pinned original reports; no saved-contract skip")
        self.runtime=copy.deepcopy(FIXTURES["runtime104_extract"])
        self.failed=copy.deepcopy(FIXTURES["failed_build"])
        self.diag=copy.deepcopy(FIXTURES["diagnostic"])
    def derive(self):
        return context.derive_saved(self.runtime,self.failed,self.diag)
    def test_16_actual_saved_substitution_only(self):
        result=self.derive()
        self.assertEqual((result["graph_nodes"],result["graph_edges"]),(949,4562))
        self.assertEqual((result["required_stack_bytes"],result["capacity_after_margin"]),(173488,88656))
        self.assertEqual(len(result["changed_nodes"]),8)
        self.assertEqual({r["delta"] for r in result["changed_nodes"]},{272})
        self.assertEqual(len(result["all_23_exports"]["candidate"]),23)
        self.assertEqual(result["old_failed_build_status"],"FAIL")
        self.assertFalse(result["host_stack_precondition_established"])
        self.assertFalse(result["default_runtime_adopted"])
        self.assertFalse(result["ordinary_user_return_qualified"])
    def test_17_input_evidence_unchanged(self):
        before=copy.deepcopy((self.runtime,self.failed,self.diag))
        self.derive()
        self.assertEqual((self.runtime,self.failed,self.diag),before)
    def test_18_original_failure_not_upgraded(self):
        self.failed["status"]="COMPILED"
        with self.assertRaises(ValueError):self.derive()
    def test_19_actual_original_report_required(self):
        self.runtime["source_file"]["sha256"]="0"*64
        with self.assertRaises(ValueError):self.derive()
    def test_20_original_raw_object_binding(self):
        p=self.runtime["original_fields"]["/proofs/syscall_exit_stack_proof"]
        p["complete_raw_object_binding"][0]["object"]["sha256"]="1"*64
        with self.assertRaises(ValueError):self.derive()
    def test_21_unchanged_nonrouter_provider(self):
        path=self.failed["libraries"]["candidate"]["object_paths"][0]
        key=str(Path(path).relative_to(self.failed["output"]))
        self.failed["compiled_objects"][key]["object_sha256"]="2"*64
        with self.assertRaises(ValueError):self.derive()
    def test_22_original_router_abi(self):
        path=self.failed["libraries"]["candidate"]["object_paths"][-1]
        key=str(Path(path).relative_to(self.failed["output"]))
        self.failed["compiled_objects"][key]["abi"][0]["parameters"]=[6,7,7]
        with self.assertRaises(ValueError):self.derive()
    def test_23_all_exports_and_no_handoff(self):
        self.diag["libraries"]["candidate"]["exports"].pop()
        with self.assertRaises(ValueError):self.derive()
        self.diag=copy.deepcopy(FIXTURES["diagnostic"])
        self.diag["libraries"]["candidate"]["exports"][0]["handoff_sites"]=1
        with self.assertRaises(ValueError):self.derive()
    def test_24_typed_bound_and_library_identity(self):
        row=self.diag["libraries"]["candidate"]["exports"][0]
        row["body_bytes"]=float(row["body_bytes"])
        with self.assertRaises(ValueError):self.derive()
        self.diag=copy.deepcopy(FIXTURES["diagnostic"])
        self.diag["libraries"]["candidate"]["file"]["sha256"]="3"*64
        with self.assertRaises(ValueError):self.derive()
    def test_25_unchanged_policy(self):
        self.diag["stack_limit_unchanged"]=262144
        with self.assertRaises(ValueError):self.derive()
        self.diag=copy.deepcopy(FIXTURES["diagnostic"])
        self.runtime["original_fields"]["/proofs/syscall_exit_stack_proof"]["configured_stack_bytes"]=524288
        with self.assertRaises(ValueError):self.derive()
    def test_26_original_return_and_wide_digest(self):
        self.runtime["original_fields"]["/proofs/callback_finish_stack_proof"]["terminal_exit_proof_sha256"]="4"*64
        with self.assertRaises(ValueError):self.derive()
        self.runtime=copy.deepcopy(FIXTURES["runtime104_extract"])
        self.runtime["original_fields"]["/proofs/callback_finish_stack_proof"]["ordinary_callback_ret_bound"]=False
        with self.assertRaises(ValueError):self.derive()
    def test_27_self_consistent_changed_edge(self):
        p=self.runtime["original_fields"]["/proofs/syscall_exit_stack_proof"]
        next(row for row in p["functions"] if row["calls"])["calls"][0]["caller_debt"]+=8
        self.runtime["original_fields"]["/proofs/callback_finish_stack_proof"]["terminal_exit_proof_sha256"]=hashlib.sha256(context.canonical(p)).hexdigest()
        with self.assertRaises(ValueError):self.derive()
    def test_28_execution_and_bool_counts(self):
        self.failed["fixture_calls"]=False
        with self.assertRaises(ValueError):self.derive()
        self.failed=copy.deepcopy(FIXTURES["failed_build"])
        self.diag["execution_audit"]["new_subject_entry_calls"]=1
        with self.assertRaises(ValueError):self.derive()

def main():
    global FIXTURES
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--failed-build",type=Path,required=True)
    parser.add_argument("--diagnostic",type=Path,required=True)
    parser.add_argument("--runtime104-extract",type=Path,required=True)
    args,remaining=parser.parse_known_args()
    paths={"failed_build":str(args.failed_build.absolute()),"diagnostic":str(args.diagnostic.absolute()),
           "runtime104_extract":str(args.runtime104_extract.absolute())}
    FIXTURES,_=context.read_evidence(paths)
    unittest.main(argv=[sys.argv[0],*remaining])

if __name__=="__main__":
    main()
