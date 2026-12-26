#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import linux_kconfig_evaluated_inventory as inventory


def profile(arch,src,profile,rows):
    return {'arch':arch,'srcarch':src,'profile':profile,'dependencies_sha256':'fixture',
            'dependencies':[{'path':p,'oid':oid} for p,oid in rows]}


class InventoryTests(unittest.TestCase):
    def test_nonlexical_dependency_is_observed_not_discarded(self):
        lexical={'Kconfig':'a','arch/x86/Kconfig':'b','arch/arm/Kconfig':'c','never/Kconfig':'d'}
        x=profile('x86_64','x86','defconfig',[('Kconfig','a'),('arch/x86/Kconfig','b')])
        arm=profile('arm','arm','defconfig',[('Kconfig','a'),('arch/arm/Kconfig','c'),('arch/arm/Kconfig-nommu','z')])
        report,u,m=inventory.assemble([x,arm],lexical)
        self.assertEqual(report['counts']['membership_rows'],5)
        self.assertEqual(report['counts']['union_parsed_files'],4)
        self.assertEqual(report['counts']['intersection_parsed_files'],1)
        self.assertEqual(report['counts']['lexical_candidates_not_observed_in_this_union'],1)
        self.assertEqual(report['actual_nonlexical_includes'][0]['path'],'arch/arm/Kconfig-nommu')
        self.assertFalse(report['inventory_complete'])
        self.assertFalse(inventory.lexical_name('arch/arm/Kconfig-nommu'))
        self.assertTrue(inventory.lexical_name('scripts/Kconfig.include'))

    def test_duplicate_profile_or_include_or_changed_blob_refused(self):
        lexical={'Kconfig':'a'};x=profile('arm','arm','defconfig',[('Kconfig','a'),('extra','b')])
        with self.assertRaisesRegex(ValueError,'duplicate evaluated profile'):
            inventory.assemble([x,x],lexical)
        with self.assertRaisesRegex(ValueError,'duplicate evaluated include'):
            inventory.assemble([profile('arm','arm','defconfig',[('Kconfig','a'),('Kconfig','a')])],lexical)
        with self.assertRaisesRegex(ValueError,'lexical/evaluated physical identity'):
            inventory.assemble([profile('arm','arm','defconfig',[('Kconfig','x')])],lexical)
        with self.assertRaisesRegex(ValueError,'physical identity differs'):
            inventory.assemble([x,profile('riscv','riscv','defconfig',[('Kconfig','a'),('extra','c')])],lexical)

if __name__=='__main__':unittest.main()
