#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Pure checks for bounded native glob inputs; no target code runs."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_glob_v1_native_cases as cases

class NativeCases(unittest.TestCase):
    def test_complete_models_and_frozen_vectors(self):
        result=cases.preflight()
        self.assertEqual(result['status'],'PASS_MODEL_ONLY')
        self.assertEqual(result['fixed_source_literals']['fixed_kernel_rows'],64)
        self.assertEqual(result['ordinary_cases'],2219)
        self.assertEqual(result['protected_cases'],61)
        self.assertEqual(result['new_native_calls'],0)

    def test_ignored_enclosing_suffix_never_repairs_view(self):
        row=cases.case('short','logical-end',b'xxa\0',b'yya\0',offsets=(2,2),lengths=(1,2),literal=cases.BAD)
        self.assertEqual(cases.expected(row)['return_code'],cases.BAD)
        row['lengths']['pattern']=2;row['literal_return']=1
        self.assertEqual(cases.expected(row)['return_code'],1)
        self.assertEqual(cases.expected(row)['roots_after'],row['roots'])

    def test_no_match_is_original_entry_not_refusal(self):
        no=cases.case('no','literal',b'a',b'b',literal=0)
        bad=cases.case('bad','missing',b'a',b'a',literal=cases.BAD)
        self.assertEqual(cases.expected(no)['original_entries'],1)
        self.assertEqual(cases.expected(bad)['original_entries'],0)

    def test_invalid_metadata_is_distinct_from_nonresident_admission(self):
        row=cases.case('shape','shape',b'',b'',lengths=(1<<63,0),literal=cases.BAD)
        self.assertEqual(cases.expected(row)['return_code'],cases.BAD)
        row['lengths']['pattern']=2
        with self.assertRaises(ValueError):cases.expected(row)

    def test_retained_counter_reset_and_fixed_storage_sizes(self):
        rows=cases.persistent_plan();self.assertEqual(len(rows),16)
        initial={};observed={}
        for plan in rows:
            key=plan['reuse'];row=plan['case'];sizes={role:len(bytes.fromhex(raw)) for role,raw in row['roots'].items()}
            initial.setdefault(key,sizes);self.assertEqual(initial[key],sizes)
            observed.setdefault(key,[]).append(cases.expected(row)['original_entries'])
        self.assertEqual(observed['frozen-source-reuse'],[0,1,0,1])
        self.assertEqual(observed['retained-admission-counter-reset'],[1,0,1,0,1,1,0,0,1,1,0,1])

    def test_exact_unique_case_inventory_and_u64_fields(self):
        for rows in (cases.ordinary_plan(),cases.protected_plan()):
            self.assertEqual(len({row['case']['id'] for row in rows}),len(rows))
            self.assertTrue(all(set(row['case'])==cases.FIELDS for row in rows))
        row=cases.case('invalid','metadata',b'\0',b'\0',lengths=(True,1))
        with self.assertRaises(ValueError):cases.expected(row)

if __name__=='__main__':unittest.main()
