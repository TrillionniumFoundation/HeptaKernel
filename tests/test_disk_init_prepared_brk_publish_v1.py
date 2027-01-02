#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only HIA source replay for the complete production copy-window guard.

No native instruction, page table, guest, or physical address is executed.
The address map is an ordinary Python dictionary of independent test words.
"""
from __future__ import annotations
import hashlib,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_prepared_brk_publish_v1 as author
import test_disk_init_shared_config_v2 as evaluator

MAX=(1<<64)-1
ROOT_PA,CONTEXT,COPY,START,END=0x200000,0x280000,0x300000,0x100000,0x400000
REQUEST=CONTEXT+2048
NX=1<<63

def fixture():
    memory={REQUEST+24:ROOT_PA,REQUEST+40:ROOT_PA+8192,
        REQUEST+72:START,REQUEST+80:END,REQUEST+120:CONTEXT}
    memory.update({CONTEXT+53248+i*8:v for i,v in enumerate((3,START,END,ROOT_PA,0,0,0,COPY))})
    memory.update({ROOT_PA+8192+i*8:(ROOT_PA+12288)|7 if i==3 else i*0x200000|0x83
                   for i in range(512)})
    memory.update({ROOT_PA+12288+i*8:({0:COPY|NX|7,1:(COPY+4096)|NX|7,511:0x7ff000|NX|3}.get(i,0))
                   for i in range(512)})
    return memory

def expected(memory):
    copy=memory[CONTEXT+53304]
    if copy%4096 or not START<=copy<copy+8192<=END:return False
    if not (copy+8192<=ROOT_PA or ROOT_PA+24576<=copy):return False
    if not (copy+8192<=CONTEXT or CONTEXT+65600<=copy):return False
    if [memory[CONTEXT+53248+i*8] for i in range(7)]!=[3,START,END,ROOT_PA,0,0,0]:return False
    for i in range(512):
        want=(ROOT_PA+12288)|7 if i==3 else i*0x200000|0x83
        mask=0x20 if i==3 else 0x60
        if memory[ROOT_PA+8192+i*8]&~mask!=want:return False
        want={0:copy|NX|7,1:(copy+4096)|NX|7,511:0x7ff000|NX|3}.get(i,0)
        if memory[ROOT_PA+12288+i*8]&~(0x60 if want else 0)!=want:return False
    return True

class SourceModel(evaluator.Model):
    def __init__(self):
        predecessor=author.BASE.read_bytes()
        helpers=b''.join(author.function(predecessor,n) for n in ('av_numeric','av_extent','av_disjoint'))
        super().__init__([author.IDENTITY+author.COPY+helpers.decode()],None)
        self.memory={}
    def run(self,name,args):
        if name=='av_load64':
            address=(args[0]+args[1])&MAX
            assert address in self.memory,('read outside modeled validated owners',address)
            return self.memory[address]
        return super().run(name,args)
    def operation(self,op,args,attr,typ):
        if op=='select':
            assert len(args)==3
            return args[1] if args[0] else args[2]
        return super().operation(op,args,attr,typ)
    def observe(self,memory,name='bp_identity'):
        self.memory=dict(memory);before=dict(self.memory);self.steps=0
        value=self.run(name,[REQUEST])
        assert type(value) is bool and self.memory==before
        return value

class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.model=SourceModel()
    def check(self,memory,value):
        self.assertEqual(expected(memory),value)
        self.assertEqual(self.model.observe(memory),value)
    def test_complete_source_inverse(self):
        proof=author.check()
        self.assertTrue(proof['complete_predecessor_inverse'])
        self.assertTrue(proof['original_source_unchanged'])
        self.assertEqual(proof['contract']['production_copy_window']['complete_copy_table_entries'],512)
    def test_actual_production_split_is_required(self):
        memory=fixture();self.check(memory,True)
        old=SourceModel()
        old.functions.update(evaluator.Model([author.function(author.BASE.read_bytes(),'bp_identity').decode()],None).functions)
        self.assertFalse(old.observe(memory))
        # Restoring a huge mapping at index 3 must not make the new guard pass.
        memory[ROOT_PA+8192+24]=0x600083;self.check(memory,False)
    def test_hardware_accessed_dirty_only_on_present_leaves(self):
        memory=fixture()
        for i in range(512):memory[ROOT_PA+8192+i*8]|=0x20 if i==3 else 0x60
        for i in (0,1,511):memory[ROOT_PA+12288+i*8]|=0x60
        self.check(memory,True)
        memory[ROOT_PA+8192+24]|=0x40;self.check(memory,False)
    def test_identity_entries_and_nonleaf_permissions(self):
        for i in (0,1,2,3,4,6,31,255,256,511):
            for bit in (1,2,4,128,1<<63):
                memory=fixture();memory[ROOT_PA+8192+i*8]^=bit
                with self.subTest(index=i,bit=bit):self.check(memory,False)
    def test_copy_endpoint_physical_and_permission_custody(self):
        for i in (0,1,511):
            for bit in (1,2,4,4096,1<<63):
                memory=fixture();memory[ROOT_PA+12288+i*8]^=bit
                with self.subTest(index=i,bit=bit):self.check(memory,False)
    def test_every_retired_loader_slot_and_absent_ad_are_exact(self):
        for i in (2,3,15,16,17,18,19,20,21,72,255,510):
            memory=fixture();memory[ROOT_PA+12288+i*8]=0x20
            with self.subTest(index=i):self.check(memory,False)
    def test_complete_paging_header(self):
        for i in range(7):
            memory=fixture();memory[CONTEXT+53248+i*8]^=1
            with self.subTest(index=i):self.check(memory,False)
    def test_copy_pair_geometry_and_custody(self):
        for address in (0,START-4096,COPY+1,END-4096,END,MAX,ROOT_PA,ROOT_PA+20480,CONTEXT,CONTEXT+65536):
            memory=fixture();memory[CONTEXT+53304]=address
            with self.subTest(address=address):self.check(memory,False)
    def test_valid_alternative_copy_pair_requires_both_exact_leaves(self):
        memory=fixture();copy=COPY+8192;memory[CONTEXT+53304]=copy
        memory[ROOT_PA+12288]=copy|NX|7;memory[ROOT_PA+12288+8]=(copy+4096)|NX|7
        self.check(memory,True)

if __name__=='__main__':
    if sys.flags.optimize or not __debug__:raise SystemExit('Assertions are required')
    unittest.main()
