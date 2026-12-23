#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only tests of explicit routed-read goldens and retained lifetimes."""
from __future__ import annotations
import ctypes,hashlib,json,struct,sys,unittest
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_read_dispatch_v1_reference as reference
import ext2_regular_fd_read_dispatch_v1_cases as cases
owner=reference.owner
MASK=reference.MASK
SUMMARY={}

class ReadDispatchModelTests(unittest.TestCase):
    def test_bindings_and_explicit_version_manifest(self):
        self.assertFalse(reference.binding()["existing_oracle_globals_modified"])
        self.assertFalse(cases.retained.binding()["existing_oracles_or_module_globals_modified"])
        cases.original_directory.oracle_binding()
        names=[row["name"] for row in cases.replacement_manifest()]
        self.assertEqual(len(names),7);self.assertEqual(len(set(names)),7)
        self.assertEqual(set(cases.RETAINED_RETURN_UPDATES),
            {"kind3-unsupported-io-0","kind3-unsupported-io-17"})
        SUMMARY["named_return_updates"]=cases.replacement_manifest()

    def test_complete_1669_four_buffer_matrix_and_continuity(self):
        counts=Counter();entries=Counter();versioned=[];names=set();flows={}
        digest=hashlib.sha256();read_entries=0;retained_set_delta=0
        originals=(reference.previous.oracle,reference.reader.oracle,
            cases.retained.regular.oracle,cases.original_directory.reference.expected)
        for row in cases.rows():
            identity=(row["scenario"],row["index"],row["name"])
            self.assertNotIn(identity,names);names.add(identity)
            result,after=cases.check_row(row)
            counts[row["cohort"]]+=1;entries[row["exported"]]+=1
            if row["read_dispatch_return_versioned"]:versioned.append(row["name"])
            retained_set_delta+=int(row.get("legacy_zero_set_return_versioned") is True)
            if row["kind"]=="call":
                flow=row["scenario"]
                if flow in flows:
                    self.assertEqual(row["before"],flows[flow]["after"],identity)
                    self.assertEqual(row["index"],flows[flow]["count"]+1,identity)
                else:self.assertEqual(row["index"],1,identity)
                flows[flow]={"after":after,"count":row["index"]}
            read_entries+=int(row.get("read_import_expected") is True)
            digest.update(repr(identity).encode()+struct.pack("<Q",result))
            for raw in (*row["input"],*after):digest.update(hashlib.sha256(raw).digest())
        self.assertEqual(dict(counts),{"retained-directory":509,"retained-regular-seek":423,
            "routed-read":689,"routed-read-lifecycle":48})
        self.assertEqual(len(names),1669);self.assertEqual(len(flows),17)
        self.assertEqual(sum(f["count"] for f in flows.values()),539)
        self.assertEqual(read_entries,23);self.assertEqual(retained_set_delta,1)
        self.assertEqual(set(versioned),set(cases.RETAINED_RETURN_UPDATES)|set(cases.PROVIDER_NONREAD_UPDATES))
        self.assertEqual(originals,(reference.previous.oracle,reference.reader.oracle,
            cases.retained.regular.oracle,cases.original_directory.reference.expected))
        SUMMARY["matrix"]={"cases":len(names),"cohorts":dict(counts),"entries":dict(entries),
            "flows":{n:r["count"] for n,r in sorted(flows.items())},"flow_steps":539,
            "new_read_steps_in_two_lifecycles":23,"retained_setup_steps_in_two_lifecycles":25,
            "preserved_previous_seek_return_change":retained_set_delta,
            "named_result_changes":sorted(versioned),"transcript_sha256":digest.hexdigest(),
            "complete_four_roots_compared":True,"actual_native_setup_calls":0}

    def test_original_215_owner_inputs_have_only_two_named_changes(self):
        names=[];changed=[]
        for row,wanted,old in cases.ancestor_rows():
            actual=reference.expected(row)
            self.assertEqual(actual,wanted,row["name"])
            if actual!=old:changed.append(row["name"])
            names.append(row["name"])
        self.assertEqual(len(names),215);self.assertEqual(len(set(names)),215)
        self.assertEqual(set(changed),set(cases.ANCESTOR_RETURN_UPDATES))
        SUMMARY["supplemental_original_owner"]={"cases":215,"changed":changed}

    def test_error_priority_shape_bound_negative_offset_descriptor_kind(self):
        fixture=cases.read_cases.fixture(1024)
        directory,fd=owner.directory_context(fixture["image"],fixture["records"][0]["directory"],inode=2)
        memory=owner.initialized(owner.canonical((dict(fd=0),)))
        count=0
        for kind,base in (("typed",fixture["context"]),("directory",directory),("memory",memory)):
            for descriptor in (0,7,MASK):
                raw=reference.request(base,nr=17,fd=descriptor,count=MASK,offset=MASK)
                self.assertEqual(reference.oracle(reference.DISPATCH,b"",raw,cases.read_cases.POISON),
                    (-22&MASK,raw,cases.read_cases.POISON),kind)
                damaged=owner.changed_word(raw,owner.HEADER,0)
                self.assertEqual(reference.oracle(reference.DISPATCH,b"",damaged,cases.read_cases.POISON),
                    (-5&MASK,damaged,cases.read_cases.POISON),kind)
                short=damaged[:-1]
                self.assertEqual(reference.oracle(reference.DISPATCH,b"",short,cases.read_cases.POISON),
                    (-22&MASK,short,cases.read_cases.POISON),kind)
                count+=3
        SUMMARY["explicit_priority_vectors"]=count

    def test_full_u64_numbers_do_not_alias_read_or_known_operations(self):
        fixture=cases.read_cases.fixture(1024);count=0
        for nr in (*reference.READ_NUMBERS,*reference.OTHER_KNOWN_NUMBERS,*reference.LIFECYCLE_NUMBERS):
            for high in (1<<32,1<<63):
                number=high|nr
                self.assertEqual(reference.route(number),0)
                raw=reference.request(fixture["context"],nr=number,fd=MASK,count=MASK,offset=MASK)
                self.assertEqual(reference.oracle(reference.DISPATCH,b"",raw,cases.read_cases.POISON),
                    (-38&MASK,raw,cases.read_cases.POISON))
                count+=1
        SUMMARY["full_width_unknown_vectors"]=count

    def test_wrong_observations_rejected_for_every_root_and_return(self):
        row=next(cases.routed_read_rows());good=cases.check_row(row)
        mutants=[("return",(good[0]+1,good[1]))]
        for index in range(4):
            roots=list(good[1]);raw=bytearray(roots[index]);raw[-1]^=1;roots[index]=bytes(raw)
            mutants.append(("complete-root-"+str(index),(good[0],tuple(roots))))
        roots=list(good[1]);roots[1]=row["input"][1]
        mutants.append(("missing-read-cursor-publication",(good[0],tuple(roots))))
        for name,wrong in mutants:
            self.assertNotEqual(wrong,good,name)
            with self.assertRaises(AssertionError,msg=name):cases.assert_row(row,wrong)
        SUMMARY["synthetic_wrong_observation_controls"]=[name for name,_ in mutants]

    def test_active_protocol_is_never_reseeded(self):
        payload=owner.coordinator.tombstone_payload()
        image,context,system,output=cases.original_directory.established_enumeration(payload)
        context=owner.request(context,217,0,0,4096)
        code,ready,_=reference.directory.enum_model.expected(
            reference.directory.PROBE,image,context,system,
            linear_return=len(payload),linear_payload=payload)
        self.assertEqual(code,1)
        with self.assertRaises(AssertionError):cases.retained.fresh(ready)
        with self.assertRaises(reference.directory.ProtocolPrecondition):
            reference.graph_expected(reference.DISPATCH,image,ready,system,output,
                linear_return=len(payload),linear_payload=payload)
        SUMMARY["active_protocol_reset_and_owner_call_refusals"]=2

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ReadDispatchModelTests))
    print(json.dumps({"schema":"heptakernel.typed-read-dispatch-model-checks.v1",
        "status":"PASS" if result.wasSuccessful() else "FAIL","tests":result.testsRun,
        "failures":len(result.failures),"errors":len(result.errors),"summary":SUMMARY,
        "new_native_calls":0,"new_hia_compilers":0,"new_gate_calls":0,"new_guests":0},sort_keys=True))
    if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
