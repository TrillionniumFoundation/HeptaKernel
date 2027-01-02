#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure owner and observer controls; no HIA or guest execution."""
from pathlib import Path
import sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_prepared_shared_vm_guest_reference_v1 as ref
import disk_init_prepared_shared_vm_guest_observer_helpers_v1 as helpers
import author_disk_init_prepared_shared_vm_guest_observer_v1 as author

class ModelChecks(unittest.TestCase):
    def test_retained_inverse(self):
        self.assertEqual(author.check()['status'],'SOURCE_DERIVATION_PASS')
    def test_transition_cycle(self):
        self.assertEqual(ref.check()['status'],'MODEL_PASS')
    def test_refusal_boundaries(self):
        for value in (ref.HEAP-1,ref.HEAP_END+1,1<<32,1<<63,ref.MAX):
            model=ref.sample();before=model.owners;result=model.brk(value)
            self.assertEqual((result['result'],result['disposition']),(ref.HEAP,1 if value<ref.HEAP else 0))
            for first,last in ((4096,9280),(752,816),(256,384)):
                self.assertEqual(model.owners[first:last],before[first:last])
    def test_query_preserves_ownership(self):
        model=ref.sample();model.brk(ref.HEAP+1);before=model.owners;result=model.brk(0)
        self.assertEqual((result['result'],result['disposition']),(ref.HEAP+1,1))
        self.assertEqual(model.owners[752:1408],before[752:1408])
        self.assertEqual(model.owners[1744:],before[1744:])
    def test_full_capacity_and_release(self):
        model=ref.sample();before=model.owners
        self.assertEqual(model.brk(ref.HEAP_END)['result'],ref.HEAP_END)
        state=ref.shared.owner_model(model.owners)
        self.assertEqual(sum(bool(p) for p in state['heap']),64)
        self.assertEqual(len(set(state['heap'])),64)
        self.assertEqual(model.brk(ref.HEAP)['result'],ref.HEAP)
        self.assertEqual(model.owners[4096:8192],before[4096:8192])
    def test_every_owner_region_detects_corruption(self):
        model=ref.sample();model.brk(ref.HEAP+17);owners=model.owners
        symbols=dict(anon_context=0x280000,anon_pt_a=0x288000,anon_pt_b=0x289000)
        def check(raw):
            def get(name,size):
                if name=='anon_init_state':return ref.words(1,0)
                assert name=='anon_context';return raw[:size]
            return helpers.owner_observation(get,symbols,dict(owners=owners,owner_state=ref.shared.owner_model(owners)))
        self.assertEqual(check(owners)['status'],'PASS')
        for at in (0,192,256,312,360,384,448,544,672,752,816,944,976,1168,1216,1280,
                   1408,1584,2048,4096,8192,8736,9280,12288,16384,16928,20480,
                   32768,40952,40960,53248,53312,65592):
            changed=bytearray(owners);changed[at]^=0x80
            with self.subTest(offset=at),self.assertRaises(AssertionError):check(bytes(changed))
    def test_interleaved_plans(self):
        with tempfile.TemporaryDirectory(prefix='heptakernel-prepared-oracle-') as d:
            base=Path(d);files={}
            for name,data in [('/vfs/alpha.bin',ref.safe_frame.ALPHA),('/vfs/beta.bin',ref.safe_frame.BETA)]:
                p=base/Path(name).name;p.write_bytes(data)
                files[name]=dict(payload_path=str(p),size=len(data),sha256=ref.support.sha(data))
            pool=ref.shared.coordinator.fixture([(ref.shared.coordinator.LOW,128*ref.PAGE,1,1)])
            symbols=dict(__kernel_start=0x100000,__kernel_end=0x358000,pml4=0x200000,anon_context=0x280000,user_first=0x230000)
            for variant in ('a','b'):
                program=ref.support.user_program(base/variant,0,variant,plan=ref.plan(variant))
                result=ref.expected(dict(program=program,files=files),symbols,pool['pool'],pool['claim'])
                expected=[18,1,ref.HEAP,ref.HEAP,ref.HEAP+17,ref.HEAP+17,0,
                    37 if variant=='a' else 43,0,0,ref.HEAP+8192-9,ref.HEAP+8192-3,
                    ref.HEAP+13,ref.HEAP+13,-95,-22,0,18,ref.HEAP,ref.HEAP,ref.HEAP,63,-38,1]
                self.assertEqual([row['signed_result'] for row in result['rows']],expected)
                state=result['owner_state']
                self.assertEqual((state['generation'],state['heap_generation'],state['byte_epoch']),(5,5,6))
                self.assertEqual(result['owners'][4096:8192],result['initial_owners'][4096:8192])
                self.assertTrue(all(raw==bytes(4096) for raw in result['physical'].values()))
                for prefix in range(1,25):self.assertEqual(ref.plan(variant,prefix),ref.plan(variant)[:prefix])

if __name__=='__main__':unittest.main()
