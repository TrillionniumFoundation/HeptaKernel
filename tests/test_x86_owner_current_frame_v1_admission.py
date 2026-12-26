#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Semantic and inverse refusal controls for owner compiler-input admission."""
import copy
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import normalize_x86_owner_current_frame_v1 as alpha
import admit_x86_owner_current_frame_v1 as admission

SAMPLE="""hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf
exports(f0)
fn f0(p:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(p:u64)
  zero:u64 = const() {"value":0}
  ok:bool = compare.eq(p,zero)
  branch ok yes(p) no()
block yes(p:u64)
  zero:u64 = const() {"value":1}
  result:u64 = int.add.wrap(p,zero)
  ret(result)
block no()
  zero:u64 = const() {"value":0}
  ret(zero)
end
"""


class AlphaTests(unittest.TestCase):
    def test_distinct_blocks_receive_function_global_names(self):
        normalized,proof=alpha.normalize(SAMPLE)
        rows=[r for block in proof["declaration_mapping"]["f0"].values() for r in block]
        self.assertEqual(len(rows),7)
        self.assertEqual(len({r["normalized"] for r in rows}),7)
        self.assertEqual(proof["function_global_original_duplicates"]["f0"],{"p":2,"zero":3})
        self.assertEqual(alpha.semantics(alpha.parse(SAMPLE)),alpha.semantics(alpha.parse(normalized)))

    def test_original_signature_and_entry_remain_aliases(self):
        normalized,_=alpha.normalize(SAMPLE)
        self.assertIn("fn f0(v0:u64)",normalized)
        self.assertIn("block start(v0:u64)",normalized)
        self.assertIn("block yes(v3:u64)",normalized)

    def test_alpha_stage_preserves_blank_records(self):
        source=SAMPLE.replace("block yes(p:u64)\n","block yes(p:u64)\n\n")
        normalized,proof=alpha.normalize(source)
        self.assertEqual(normalized.count("\n\n"),1)
        self.assertTrue(proof["exact_original_inverse"])
        self.assertEqual(alpha.render(alpha.parse(normalized),proof["declaration_mapping"])[0],source)

    def test_alpha_stage_does_not_renumber_functions_or_exports(self):
        source=SAMPLE.replace("exports(f0)","exports(f8)").replace("fn f0(","fn f8(")
        normalized,proof=alpha.normalize(source)
        self.assertEqual(proof["exports"],["f8"])
        self.assertIn("fn f8(",normalized)

    def test_mutated_def_use_is_not_equivalent(self):
        normalized,proof=alpha.normalize(SAMPLE)
        changed=normalized.replace("compare.eq(v0,v1)","compare.eq(v1,v1)")
        self.assertNotEqual(alpha.semantics(alpha.parse(normalized)),alpha.semantics(alpha.parse(changed)))
        with self.assertRaisesRegex(ValueError,"Saved normalization"):
            alpha.verify(SAMPLE,changed,proof)

    def test_opcode_literal_type_and_edges_are_not_alpha_changes(self):
        normalized,proof=alpha.normalize(SAMPLE)
        changes=[('int.add.wrap','int.sub.wrap'),('{"value":1}','{"value":2}'),
                 ('v4:u64 = const','v4:u32 = const'),('branch v2 yes(v0) no()','branch v2 yes(v1) no()')]
        for before,after in changes:
            with self.subTest(change=before):
                changed=normalized.replace(before,after)
                self.assertNotEqual(changed,normalized)
                with self.assertRaisesRegex(ValueError,"Saved normalization"):
                    alpha.verify(SAMPLE,changed,proof)

    def test_same_block_redefinition_is_refused(self):
        changed=SAMPLE.replace('  ok:bool', '  zero:u64 = const() {"value":9}\n  ok:bool')
        with self.assertRaisesRegex(ValueError,"Duplicate SSA"):
            alpha.normalize(changed)

    def test_cross_block_implicit_reference_is_refused(self):
        changed=SAMPLE.replace('  zero:u64 = const() {"value":1}\n','')
        with self.assertRaisesRegex(ValueError,"outside current block"):
            alpha.normalize(changed)

    def test_forward_reference_is_refused(self):
        changed=SAMPLE.replace("compare.eq(p,zero)","compare.eq(p,later)")
        with self.assertRaisesRegex(ValueError,"before definition"):
            alpha.normalize(changed)

    def test_entry_signature_mismatch_is_refused(self):
        changed=SAMPLE.replace("block start(p:u64)","block start(other:u64)")
        with self.assertRaisesRegex(ValueError,"Signature and entry"):
            alpha.normalize(changed)

    def test_cfg_argument_mismatch_is_refused(self):
        changed=SAMPLE.replace("yes(p) no()","yes() no()")
        with self.assertRaisesRegex(ValueError,"CFG argument"):
            alpha.normalize(changed)

    def test_inverse_mapping_tamper_is_refused(self):
        normalized,proof=alpha.normalize(SAMPLE)
        bad=copy.deepcopy(proof)
        bad["declaration_mapping"]["f0"]["no"][0]["original"]="different"
        with self.assertRaisesRegex(ValueError,"Saved normalization"):
            alpha.verify(SAMPLE,normalized,bad)


@unittest.skipUnless(alpha.SOURCE.is_file(),"Full frozen source requires the repository checkout")
class FrozenAdmissionTests(unittest.TestCase):
    def test_full_source_and_separate_empty_line_stage(self):
        source=alpha.SOURCE.read_bytes()
        self.assertEqual((len(source),alpha.sha(source)),(alpha.SOURCE_BYTES,alpha.SOURCE_SHA256))
        renamed,proof=alpha.normalize(source.decode("ascii"))
        admitted,whitespace=admission.remove_empty_lines(renamed)
        self.assertEqual((proof["functions"],len(proof["exports"]),proof["ssa_definitions"]),(28,12,2871))
        self.assertEqual(len(renamed)-len(admitted),4)
        self.assertEqual([e["line"] for e in whitespace["edits"]],[894,2046,2064,2235])
        self.assertEqual(alpha.semantics(alpha.parse(renamed)),alpha.semantics(alpha.parse(admitted)))

    def test_new_empty_record_is_not_silently_admitted(self):
        renamed,_=alpha.normalize(alpha.SOURCE.read_text())
        with self.assertRaisesRegex(ValueError,"Empty-line admission inventory"):
            admission.remove_empty_lines(renamed+"\n")


if __name__=="__main__":
    unittest.main()
