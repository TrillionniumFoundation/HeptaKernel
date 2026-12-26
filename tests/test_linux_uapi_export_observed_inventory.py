#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import linux_uapi_export_inventory as original
import linux_uapi_export_observed_inventory as observed
class DistinctObservationScopes(unittest.TestCase):
    def test_explicit_hexagon_and_observed_xtensa_are_not_original_qualified(self):
        for name,arch,count in [('linux-uapi-export-evaluated-hexagon-v60-20261224','hexagon',991),
                                ('linux-uapi-export-observed-xtensa-20261224','xtensa',989)]:
            p=ROOT/'validation'/name
            with self.assertRaisesRegex(ValueError,'unqualified export'):
                original.read_scope(p)
            r=observed.additional(p,arch);self.assertEqual(len(r['rows']),count)
            self.assertNotEqual(r['target_scope'],'QUALIFIED_ORIGINAL_REQUEST')
if __name__=='__main__':unittest.main()
