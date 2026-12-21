#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact retained-versus-normalized metadata model boundary; no native calls."""
from __future__ import annotations
import copy,sys,unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Metadata model regressions require assertions')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_owned_stat_metadata as subject


class MetadataBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.count=0;cls.upgrades=[];cls.changed=[]
        for family,group,label,packet,user,state,reference,original in subject.fixtures():
            cls.count+=1;selected=subject.at_reference.expected(subject.normalized(packet),user,state)
            args=(family,group,label,packet,user,state,reference,original,selected)
            upgrade=subject.path_upgrade(*args)
            if upgrade is not None:
                cls.upgrades.append(upgrade);cls.changed.append(args)

    def test_only_four_explicit_paths_diverge(self):
        self.assertEqual(self.count,33321)
        actual={(x['group'],x['label'],x['number'],bytes.fromhex(x['pathname_hex'])) for x in self.upgrades}
        expected={('component-and-capture','5-4',4,b'/\0'),('component-and-capture','5-6',6,b'/\0'),
            ('component-and-capture','6-4',4,b'//alpha\0'),('component-and-capture','6-6',6,b'//alpha\0')}
        self.assertEqual(actual,expected)
        self.assertEqual(len(self.upgrades),4)

    def test_old_refusal_and_all_roots_remain_fixed(self):
        for family,group,label,packet,user,state,reference,original,selected in self.changed:
            with self.subTest(label=label):
                self.assertEqual(original['signed_status'],-95)
                self.assertEqual(original['after'],(reference,user,state))
                self.assertEqual(selected['signed_status'],0)
                self.assertEqual(selected['after'][0],subject.normalized(packet))
                self.assertEqual(selected['after'][2],state)

    def test_unknown_differential_is_refused(self):
        for args in self.changed:
            mutated=list(args);mutated[2]='unlisted-path'
            with self.subTest(label=args[2]),self.assertRaises(AssertionError):
                subject.path_upgrade(*mutated)

    def test_changed_old_errno_is_refused(self):
        for args in self.changed:
            mutated=list(args);mutated[7]=dict(args[7],signed_status=-22)
            with self.subTest(label=args[2]),self.assertRaises(AssertionError):
                subject.path_upgrade(*mutated)

    def test_different_selected_phase_is_refused(self):
        for args in self.changed:
            mutated=list(args);mutated[8]=dict(args[8],phase='unlisted-resolution')
            with self.subTest(label=args[2]),self.assertRaises(AssertionError):
                subject.path_upgrade(*mutated)

    def test_changed_original_user_root_is_refused(self):
        for args in self.changed:
            mutated=list(args);original=args[7]
            changed=bytes([original['after'][1][0]^1])+original['after'][1][1:]
            mutated[7]=dict(original,after=(args[6],changed,args[5]))
            with self.subTest(label=args[2]),self.assertRaises(AssertionError):
                subject.path_upgrade(*mutated)


if __name__=='__main__':unittest.main()
