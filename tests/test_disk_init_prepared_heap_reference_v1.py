#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Heap-byte boundary tests before actual guest qualification."""
from __future__ import annotations
import sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_prepared_heap_reference_v1 as h
s=h.support

def saved(nr,fd=0,address=0,count=0):
    r=dict(s.raw.SEEDS,rax=nr,rdi=fd,rsi=address,rdx=count,r10=0,
        rcx=0x40000123,r11=0x202,rsp=s.USER_RSP)
    return h.words(*(r[n] for n in s.raw.SAVED_ORDER))

class HeapBytes(unittest.TestCase):
    def fixture(self,pages=1):
        vm=h.base.sample();vm.brk(h.HEAP+pages*h.PAGE-17)
        event=dict(counter=2,kind='zero-fill',pages=pages,seed=0x0123456789abcdef)
        witness=h.event_expected(vm,event)
        self.assertEqual(len(witness),64);self.assertEqual(h.word(witness,24),0)
        payload=bytes((i*19+7)%256 for i in range(256))
        model=s.host.imported_model(payload,b'beta-data')
        state=s.host.canonical(model)
        user=bytearray(b'Z'*h.PAGE);user[32:40]=b'alpha\0\0\0'
        value,packet,arena,state=s.unified.model_result(model,saved(2,s.COPY+32,2)+s.host.namespace(),
            bytes(user)+bytes(96),state)
        self.assertEqual(value,0)
        return vm,arena,state,payload

    def invoke(self,nr,vm,arena,state,offset,count,fd=0):
        return h.owned_scalar(saved(nr,fd,h.HEAP+offset,count),arena,state,vm,bytes(64),bytes(192))

    def test_read_prefix_changes_only_copied_heap_bytes_and_cursor(self):
        vm,arena,state,payload=self.fixture();owners=vm.owners
        frame=next(iter(vm.physical));before=vm.physical[frame]
        value,after,new,q,request,plan=self.invoke(0,vm,arena,state,h.PAGE-13,41)
        self.assertEqual(value,13);self.assertEqual(h.word(q,128),13)
        self.assertEqual(h.word(plan,40),13)
        self.assertEqual(vm.physical[frame],before[:-13]+payload[:13])
        self.assertEqual(h.word(new,400),13)
        self.assertEqual(after[96:137],payload[:41])
        self.assertEqual(vm.owners,owners)

    def test_write_prefix_commits_only_the_prefix(self):
        vm,arena,state,payload=self.fixture();physical=dict(vm.physical)
        frame=next(iter(physical));expected=physical[frame][-13:]
        value,after,new,q,request,plan=self.invoke(1,vm,arena,state,h.PAGE-13,41)
        self.assertEqual(value,13);self.assertEqual(h.word(q,128),13)
        self.assertEqual(new[784:1040],expected+payload[13:])
        self.assertEqual(h.word(new,400),13)
        self.assertEqual(h.word(new,776),len(payload))
        self.assertEqual(vm.physical,physical)

    def test_unmapped_positive_read_does_not_publish_cursor_or_heap(self):
        vm,arena,state,payload=self.fixture();physical=dict(vm.physical)
        value,after,new,q,request,plan=self.invoke(0,vm,arena,state,h.PAGE,41)
        self.assertEqual(s.host.signed(value),-14)
        self.assertEqual(new,state);self.assertEqual(vm.physical,physical)
        self.assertEqual(h.word(q,128),0);self.assertEqual(h.word(plan,40),0)
        self.assertEqual(after[96:137],payload[:41])

    def test_zero_count_skips_mapping_request(self):
        for nr in (0,1):
            with self.subTest(nr=nr):
                vm,arena,state,_=self.fixture();physical=dict(vm.physical)
                value,after,new,q,request,plan=self.invoke(nr,vm,arena,state,h.PAGE,0)
                self.assertEqual(value,0);self.assertEqual((after,new),(arena,state))
                self.assertEqual((request,plan),(bytes(64),bytes(192)))
                self.assertEqual(vm.physical,physical)

    def test_bad_descriptor_and_oversize_precede_mapping(self):
        for nr in (0,1):
            for fd,count,error in ((8,41,-9),(0,h.PAGE+1,-22)):
                with self.subTest(nr=nr,fd=fd,count=count):
                    vm,arena,state,_=self.fixture();physical=dict(vm.physical)
                    value,after,new,q,request,plan=self.invoke(nr,vm,arena,state,73,count,fd)
                    self.assertEqual(s.host.signed(value),error)
                    self.assertEqual((after,new),(arena,state))
                    self.assertEqual((request,plan),(bytes(64),bytes(192)))
                    self.assertEqual(vm.physical,physical)

    def test_full_page_cross_mapping_write_uses_both_frames(self):
        vm,arena,state,_=self.fixture(2);frames,raw=h.heap_bytes(vm,2)
        physical=dict(vm.physical)
        value,after,new,q,request,plan=self.invoke(1,vm,arena,state,73,h.PAGE)
        self.assertEqual(value,h.PAGE);self.assertEqual(h.word(plan,48),2)
        self.assertEqual(new[784:784+h.PAGE],raw[73:73+h.PAGE])
        self.assertEqual(h.word(new,400),h.PAGE);self.assertEqual(h.word(new,776),h.PAGE)
        self.assertEqual(vm.physical,physical)

    def test_release_and_reuse_zero_the_old_pattern(self):
        vm,arena,state,_=self.fixture(2);frames,raw=h.heap_bytes(vm,2)
        self.assertTrue(any(raw))
        vm.brk(h.HEAP);vm.brk(h.HEAP+2*h.PAGE-17)
        reused,zero=h.heap_bytes(vm,2)
        self.assertEqual(reused,frames);self.assertEqual(zero,bytes(2*h.PAGE))
        witness=h.event_expected(vm,dict(counter=5,kind='zero-fill',pages=2,seed=0xfedcba9876543210))
        self.assertEqual(h.word(witness,24),0)
        self.assertNotEqual(h.heap_bytes(vm,2)[1],raw)

    def test_matrix_is_exact_and_witnesses_follow_allocations(self):
        self.assertEqual(len(h.definitions()),17)
        returns=0
        for row in h.definitions():
            plan,events=h.stimulus(dict(scenario=row['label'],variant='a'))
            self.assertEqual(len({e['counter'] for e in events}),len(events))
            self.assertTrue(all(0<e['counter']<len(plan) for e in events))
            returns+=len(plan)
        self.assertEqual(returns,86)

if __name__=='__main__':unittest.main()
