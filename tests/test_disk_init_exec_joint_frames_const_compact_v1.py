#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure structural equivalence controls for the separate compact joint owner."""
from __future__ import annotations
import copy
import json
import re
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_disk_init_exec_joint_frames_const_compact_v1 as compact


def scalar_fixture(first=7,second=7,kind="u64"):
    return ("""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(sample)
fn sample(input:"""+kind+""") -> ("""+kind+""") effects() entry(start)
block start(input:"""+kind+""")
  first:"""+kind+""" = const() {"value":"""+json.dumps(first,separators=(",",":"))+"""}
  second:"""+kind+""" = const() {"value":"""+json.dumps(second,separators=(",",":"))+"""}
  result:"""+kind+""" = int.add.wrap(input,second)
  ret(result)
end
""").encode()


def checked(raw):
    candidate,ledger=compact.transform(raw)
    return candidate,ledger,compact.verify_transform(raw,candidate,ledger)


class ConstantCompactionContracts(unittest.TestCase):
    def test_complete_original_owner_and_separate_provider_bindings(self):
        binding=compact.source_binding()
        raw,certificate=compact.generate()
        self.assertEqual(compact.sha(compact.PARENT.read_bytes()),compact.PARENT_SHA)
        self.assertEqual(compact.SOURCE.read_bytes(),raw)
        self.assertNotEqual(binding["source"],binding["parent"])
        self.assertNotEqual(binding["sha256"],binding["parent_sha256"])
        self.assertEqual(certificate["proof"]["removed_constants"],141)
        self.assertEqual(certificate["proof"]["original_counts"]["functions"],20)
        self.assertEqual(json.loads(compact.ABI.read_bytes()),compact.contract(raw,certificate))

    def test_exact_scalar_value_elimination_and_full_instruction_stream(self):
        raw=scalar_fixture()
        result,ledger,proof=checked(raw)
        self.assertNotIn(b"second:u64 =",result)
        self.assertIn(b"int.add.wrap(input,first)",result)
        self.assertEqual(proof["removed_constants"],1)
        self.assertEqual(ledger["substitutions"][0]["removed"],"second")
        self.assertEqual(compact.expanded_stream(raw)[0],compact.expanded_stream(result)[0])

    def test_full_width_literals_never_narrow(self):
        for value in (1<<32,(1<<63)+1,(1<<64)-1):
            result,ledger,proof=checked(scalar_fixture(value,value))
            self.assertIn(str(value).encode(),result)
            self.assertEqual(ledger["substitutions"][0]["value"],value)
            self.assertEqual(proof["removed_constants"],1)

    def test_different_values_never_merge(self):
        raw=scalar_fixture(0,1<<32)
        result,ledger,proof=checked(raw)
        self.assertEqual(result,raw)
        self.assertEqual(ledger,{"substitutions":[],"rewritten_lines":[]})
        self.assertEqual(proof["removed_constants"],0)

    def test_equal_numeric_literals_of_different_types_never_merge(self):
        raw=scalar_fixture(7,7).replace(b"second:u64",b"second:usize").replace(
            b"int.add.wrap(input,second)",b"int.add.wrap(input,first)")
        result,ledger,proof=checked(raw)
        self.assertEqual(result,raw)
        self.assertEqual(proof["removed_constants"],0)

    def test_distinct_bool_and_integer_types_and_literals(self):
        raw=scalar_fixture().replace(b"  first:u64",b'  flag:bool = const() {"value":true}\n  first:u64')
        result,ledger,proof=checked(raw)
        self.assertIn(b"flag:bool",result)
        self.assertEqual(proof["removed_constants"],1)

    def test_block_boundary_prevents_cross_block_reuse(self):
        raw=b"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(sample)
fn sample(input:u64) -> (u64) effects() entry(start)
block start(input:u64)
  first:u64 = const() {"value":7}
  jump next(first)
block next(carried:u64)
  second:u64 = const() {"value":7}
  result:u64 = int.add.wrap(carried,second)
  ret(result)
end
"""
        result,ledger,proof=checked(raw)
        self.assertEqual(result,raw)
        self.assertEqual(proof["removed_constants"],0)

    def test_no_attribute_or_callee_name_rewrite(self):
        raw=scalar_fixture().replace(b"exports(sample)\n",
            b"exports(sample)\nimport second(u64) -> (u64) effects()\n").replace(
            b"  result:u64 = int.add.wrap(input,second)",
            b'  result:u64 = call(second) {"function":"second"}')
        result,ledger,proof=checked(raw)
        self.assertIn(b'call(first) {"function":"second"}',result)
        self.assertEqual(proof["removed_constants"],1)

    def test_loan_operation_and_order_are_preserved(self):
        raw=b"""hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(sample)
fn sample(root:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(root:mutbuf)
  at:usize = const() {"value":0}
  duplicate:usize = const() {"value":0}
  size:usize = const() {"value":4096}
  view:mutbuf = borrow.mut_range(root,duplicate,size)
  byte:u8 = const() {"value":0}
  _ = buffer.fill(view,byte)
  _ = loan.end(view)
  result:u64 = const() {"value":0}
  ret(result)
end
"""
        result,ledger,proof=checked(raw)
        self.assertIn(b"borrow.mut_range(root,at,size)",result)
        self.assertEqual(compact.expanded_stream(raw)[0],compact.expanded_stream(result)[0])
        self.assertEqual(proof["original_counts"]["nonconstant_operations"],3)

    def test_forged_type_in_substitution_receipt_is_rejected(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        ledger["substitutions"][0]["type"]="u32"
        with self.assertRaisesRegex(AssertionError,"same scalar type"):
            compact.verify_transform(raw,result,ledger)

    def test_forged_high32_literal_in_updated_receipt_is_rejected(self):
        raw=scalar_fixture(1<<32,1<<32);result,ledger,_=checked(raw)
        ledger["substitutions"][0]["value"]=0
        with self.assertRaisesRegex(AssertionError,"exact typed literal"):
            compact.verify_transform(raw,result,ledger)

    def test_later_definition_cannot_dominate_the_removed_constant(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        row=ledger["substitutions"][0]
        row["retained_line"]=row["removed_line"]+1
        with self.assertRaisesRegex(AssertionError,"strictly dominates"):
            compact.verify_transform(raw,result,ledger)

    def test_changed_nonconstant_operation_with_updated_rewrite_receipt_rejects(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        result=result.replace(b"int.add.wrap",b"int.sub.wrap")
        ledger["rewritten_lines"][0]["after"]=ledger["rewritten_lines"][0]["after"].replace(
            "int.add.wrap","int.sub.wrap")
        with self.assertRaisesRegex(AssertionError,"only recorded dominated"):
            compact.verify_transform(raw,result,ledger)

    def test_changed_result_or_branch_order_cannot_hide_in_literal_normalization(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        with self.assertRaises(AssertionError):
            compact.verify_transform(raw,result.replace(b"ret(result)",b"ret(first)"),ledger)

    def test_missing_rewrite_or_duplicate_deletion_receipt_rejects(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        absent=copy.deepcopy(ledger);absent["rewritten_lines"]=[]
        with self.assertRaises(AssertionError):
            compact.verify_transform(raw,result,absent)
        repeated=copy.deepcopy(ledger);repeated["substitutions"]*=2
        with self.assertRaises(AssertionError):
            compact.verify_transform(raw,result,repeated)

    def test_extra_unused_const_requires_an_exact_source_transform_and_rejects(self):
        raw=scalar_fixture();result,ledger,_=checked(raw)
        extra=result.replace(b"  ret(result)",b'  extra:u64 = const() {"value":9}\n  ret(result)')
        self.assertEqual(compact.expanded_stream(result)[0],compact.expanded_stream(extra)[0])
        with self.assertRaisesRegex(AssertionError,"complete candidate reconstructs"):
            compact.verify_transform(raw,extra,ledger)

    def test_changed_loan_end_cannot_be_accepted_as_a_constant_transform(self):
        raw=compact.PARENT.read_bytes()
        result,ledger,_=checked(raw)
        changed,count=re.subn(rb"(?m)^  _ = loan\.end\([^\n]*\)\n",b"",result,count=1)
        self.assertEqual(count,1)
        with self.assertRaises(AssertionError):
            compact.verify_transform(raw,changed,ledger)

    def test_undefined_and_duplicate_ssa_are_rejected_by_independent_parser(self):
        for raw in (scalar_fixture().replace(b"int.add.wrap(input,second)",b"int.add.wrap(missing,second)"),
                    scalar_fixture().replace(b"result:u64",b"input:u64")):
            with self.assertRaises(AssertionError):
                compact.expanded_stream(raw)

    def test_empty_or_unsupported_source_is_rejected(self):
        for raw in (b"",scalar_fixture().replace(b"int.add.wrap(input,second)",b"unknown [input,second]"),
                    scalar_fixture().replace(b'{"value":7}',b'{"value":7,"mode":"unsafe"}',1)):
            with self.assertRaises((AssertionError,ValueError)):
                checked(raw)


def deny_native(event,args):
    if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.string_at"):
        raise AssertionError(("pure compaction test attempted native execution",event))


if __name__=="__main__":
    sys.addaudithook(deny_native)
    unittest.main()
