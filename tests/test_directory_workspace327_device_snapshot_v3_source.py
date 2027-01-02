#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure source, ownership geometry and exact inverse checks for device snapshot v3."""
from __future__ import annotations
import json,sys,unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_directory_workspace327_device_snapshot_v3 as author
import directory_workspace327_fd_cpl3_guest_v2_cases as cases

class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _,cls.contents=author.inputs()
        cls.original=author.original_source(cls.contents)
        cls.candidate=author.derive(cls.original)
    def rejected(self,raw):
        with self.assertRaises(ValueError):author.validate_candidate(raw,self.original)
    def test_checked_in_complete_source_and_abi(self):
        abi=author.check()
        self.assertEqual(abi['source']['bytes'],len(self.candidate))
        self.assertEqual(abi['provenance']['whole_function_inventory'],27)
        self.assertEqual(abi['provenance']['unchanged_complete_functions'],26)
        self.assertTrue(abi['provenance']['complete_source_inverse_equal'])
        self.assertFalse(abi['qualification']['native_compilation'])
        self.assertFalse(abi['qualification']['guest_execution'])
    def test_both_arena_adaptations_recover_originals(self):
        for adapted,original in (
          ('src/disk_init_virtio_blk_snapshot.hepta','src/x86_virtio_blk_snapshot.hepta'),
          ('src/disk_init_virtio_blk_access.hepta','src/x86_virtio_blk_legacy_access.hepta')):
            with self.subTest(source=adapted):
                self.assertEqual(author.layout.restore_source(adapted,self.contents[adapted]),self.contents[original])
    def test_full_composition_and_destination_inverse(self):
        raw=self.candidate
        for old,new in author.REPLACEMENTS:raw=raw.replace(new,old,1)
        self.assertEqual(raw,self.original)
        before,after=author.functions(raw),author.functions(self.candidate)
        for name in before:
            if name!='f0':self.assertEqual(before[name],after[name],name)
    def test_each_function_mutation_rejected(self):
        for name,body in author.functions(self.candidate).items():
            with self.subTest(function=name):
                self.rejected(self.candidate.replace(body,body+b'\n',1))
    def test_missing_driver_function_rejected(self):
        self.rejected(self.candidate.replace(author.functions(self.candidate)['poll_request'],b'',1))
    def test_extra_function_rejected(self):
        self.rejected(self.candidate+b'fn extra() -> (u64) effects() entry(start)\nblock start()\n  v:u64 = const() {"value":0}\n  ret(v)\nend\n')
    def test_original_eight_mib_destination_rejected(self):
        self.rejected(self.original)
    def test_only_admission_relocation_rejected(self):
        old,new=author.REPLACEMENTS[1];self.rejected(self.candidate.replace(new,old,1))
    def test_only_copy_relocation_rejected(self):
        old,new=author.REPLACEMENTS[0];self.rejected(self.candidate.replace(new,old,1))
    def test_original_conflicting_four_five_mib_arenas_rejected(self):
        unsafe=author.predecessor.derive(author.predecessor.original_source(self.contents))
        self.assertNotEqual(unsafe,self.candidate);self.rejected(unsafe)
    def test_fixed_device_literals(self):
        entry=author.functions(self.candidate)['f0']
        for text in (
          b's3_ctx:u64 = const() {"value":6225920}',
          b's3_dma:u64 = const() {"value":6160384}',
          b's12_payload:u64 = const() {"value":6193664}'):
            self.assertIn(text,entry)
        safe_driver=author.functions(self.original)['snapshot_block_driver']
        self.assertEqual(safe_driver,author.functions(self.candidate)['snapshot_block_driver'])
    def test_poll_budget_copy_width_and_capacity_cannot_change(self):
        for old,new in ((b'"value":1000000',b'"value":1000001'),
                        (b's12_step:u64 = const() {"value":4}',b's12_step:u64 = const() {"value":8}'),
                        (b's1_maximum:u64 = const() {"value":16384}',b's1_maximum:u64 = const() {"value":16385}')):
            with self.subTest(site=old):
                self.assertIn(old,self.candidate);self.rejected(self.candidate.replace(old,new,1))
    def test_profile_export_and_scalar_width_cannot_change(self):
        for old,new in ((b'kernel-tlb.v1',b'kernel-tlb.v2'),(b'exports(f0)',b'exports(other)'),
                        (b's1_snapshot_bytes:u64',b's1_snapshot_bytes:u32')):
            with self.subTest(site=old):self.rejected(self.candidate.replace(old,new,1))
    def test_exact_serialized_abi(self):
        raw=author.ABI.read_bytes();abi=json.loads(raw)
        self.assertEqual(raw,(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode())
        self.assertEqual(abi['signature']['result'],'u64')
        self.assertEqual(abi['preserved_device_ranges']['queue_pfn'],0x5e0)
    def test_device_ranges_cannot_relocate_one_call(self):
        old=b's6_dma:u64 = const() {"value":6160384}'
        self.assertIn(old,self.candidate)
        self.rejected(self.candidate.replace(old,b's6_dma:u64 = const() {"value":4194304}',1))

class OwnershipTests(unittest.TestCase):
    arenas=((0xc01000,0x2600000),(0x2600000,0x4000000))
    def admit(self,n=0x800000,end=0x5d6000,arenas=None):
        return author.reservation(n,end,self.arenas if arenas is None else arenas)
    def test_full_extent_is_outside_both_original_managed_arenas(self):
        r=self.admit()
        self.assertEqual(r['snapshot'],dict(address=0x4000000,bytes=0x800000,admission_pages=2048,admission_end=0x4800000))
        self.assertTrue(r['resources_retained_until_guest_exit'])
        self.assertFalse(r['reset_or_quiesce_claimed'])
    def test_page_rounding_is_included_in_firmware_admission(self):
        r=self.admit(512)
        self.assertEqual(r['snapshot']['admission_pages'],1)
        self.assertEqual(r['snapshot']['admission_end'],0x4001000)
    def test_zero_unaligned_oversized_full_u64_extents_rejected(self):
        for n in (0,1,511,513,0x800200,0x800000+(1<<32),True,512.0):
            with self.subTest(bytes=n):
                with self.assertRaises(ValueError):self.admit(n)
    def test_original_resident_fence_is_preserved(self):
        for end in (0x100000,0x5df000,0x5e0000,0x5d6001,True):
            with self.subTest(end=end):
                with self.assertRaises(ValueError):self.admit(end=end)
    def test_managed_overlap_or_snapshot_overlap_rejected(self):
        for spans in (((0xc01000,0x3000000),(0x2600000,0x4000000)),
                      ((0xc01000,0x2600000),(0x2600000,0x4001000)),
                      ((0xc00000,0x2600000),(0x2600000,0x4000000)),
                      ((0xc01000,0x2600000),(0x2600001,0x4000000))):
            with self.subTest(spans=spans):
                with self.assertRaises(ValueError):self.admit(arenas=spans)
    def test_all_ten_original_images_fit_exact_sector_interface(self):
        catalog=cases.catalog()
        self.assertEqual(len(catalog),10)
        for case in catalog:
            raw=case['image']
            with self.subTest(name=case['name']):
                r=self.admit(len(raw))
                self.assertEqual(len(raw)%512,0)
                self.assertGreaterEqual(len(raw)//512,1)
                self.assertLessEqual(len(raw)//512,16384)
                self.assertEqual(r['snapshot']['bytes'],len(raw))
    def test_closed_range_requires_two_explicit_arenas(self):
        for spans in ((),self.arenas[:1],self.arenas+(self.arenas[0],),(None,self.arenas[1])):
            with self.subTest(spans=spans):
                with self.assertRaises(ValueError):self.admit(arenas=spans)
if __name__=='__main__':unittest.main(verbosity=2)
