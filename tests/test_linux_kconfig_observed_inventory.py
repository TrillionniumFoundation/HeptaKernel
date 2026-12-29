#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import sys,json,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import linux_kconfig_observed_inventory as observation
import linux_kconfig_evaluated_inventory as qualified

class HeldObservation(unittest.TestCase):
    def test_original_qualification_inventory_still_refuses_held_archives(self):
        for arch in ('hexagon','xtensa'):
            directory=ROOT/'validation'/f'linux-kconfig-evaluated-{arch}-hold-20261224'
            data=qualified.read_evidence(directory)
            with self.assertRaisesRegex(ValueError,'unexpected evaluated report status'):
                qualified.read_profiles(data)
            rows,scope,status=observation.held_rows(data,arch)
            self.assertEqual(len(rows),3)
            self.assertEqual(len(scope),1942)
            self.assertTrue(all(x['target_qualification'] is False for x in status))

    def test_observation_rejects_unknown_or_relabelled_hold(self):
        with self.assertRaisesRegex(ValueError,'unknown original target HOLD'):
            observation.held_rows({},'um')
        d=qualified.read_evidence(ROOT/'validation/linux-kconfig-evaluated-hexagon-hold-20261224')
        report=json.loads(d['hexagon/report.json']);report['status']='PARTIAL_EVALUATED_BOUND_CROSS_KBUILD_PROFILES'
        d['hexagon/report.json']=json.dumps(report).encode()
        with self.assertRaisesRegex(ValueError,'original held target identity'):
            observation.held_rows(d,'hexagon')

if __name__=='__main__':unittest.main()
