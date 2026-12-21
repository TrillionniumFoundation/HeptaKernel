#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent root metadata packing and complete owned stat model regressions."""
from __future__ import annotations
import struct,sys,tempfile,time,unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned stat oracle regressions require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_owned_stat_runtime_support as oracle
import disk_init_pmm_observer as pmm


def root_record():
    # x86-64 stat layout from native-vfs-newfstatat-abi.json, independently packed.
    record=bytearray(144)
    for offset,value in ((0,1),(8,3),(16,2),(40,0),(48,96),(56,4096),(64,0)):
        struct.pack_into('<Q',record,offset,value)
    struct.pack_into('<I',record,24,0o040755)
    return bytes(record)


class MetadataPacking(unittest.TestCase):
    def test_cwd_and_root_path_records_use_all_directory_fields(self):
        for phase in ('publish-cwd','publish-root-path'):
            with self.subTest(phase=phase):
                prediction=dict(phase=phase,inode=3,size=96,after=(b'ignored',bytes([0xde])*4096,b'ignored'))
                self.assertEqual(oracle.record_from_prediction(oracle.at_reference,prediction),root_record())

    def test_regular_records_remain_independently_packed(self):
        for model in (oracle.at_reference,oracle.path_reference):
            for inode,size in ((1,0),(2,3073),(1,133)):
                with self.subTest(model=model.__name__,inode=inode,size=size):
                    prediction=dict(phase='publish-path',inode=inode,size=size,after=(None,root_record(),None))
                    expected=bytearray(144)
                    for offset,value in ((0,1),(8,inode),(16,1),(40,0),(48,size),(56,4096),(64,8)):
                        struct.pack_into('<Q',expected,offset,value)
                    struct.pack_into('<I',expected,24,0o100600)
                    self.assertEqual(oracle.record_from_prediction(model,prediction),bytes(expected))

    def test_directory_identity_does_not_follow_mutated_prediction(self):
        for inode,size in ((1,96),(3,0),(2,3073)):
            with self.subTest(inode=inode,size=size),self.assertRaises(AssertionError):
                oracle.record_from_prediction(oracle.at_reference,dict(phase='publish-cwd',inode=inode,size=size))

    def test_published_stage_cannot_supply_expected_record(self):
        prediction=dict(phase='publish-cwd',inode=3,size=96,after=(b'',b'forged',b''))
        self.assertEqual(oracle.record_from_prediction(oracle.at_reference,prediction),root_record())
        prediction['after']=(b'',oracle.at_reference.stat_bytes(3,96),b'')
        self.assertEqual(oracle.record_from_prediction(oracle.at_reference,prediction),root_record())


class OwnedRequestNormalization(unittest.TestCase):
    def test_directory_and_repeated_slash_are_explicit_owned_semantic_changes(self):
        for number in (4,6):
            for pathname in (b'/\0',b'//alpha\0'):
                with self.subTest(number=number,path=pathname):
                    case=oracle.path_reference.fixture('owned-normalization','case',nr=number,name=pathname,output=0x40006011)
                    q,user,state=case.before
                    old=oracle.path_reference.expected(q,user,state)
                    self.assertEqual(old['signed_status'],-95)
                    self.assertEqual(old['after'],(q,user,state))
                    reference=oracle.owned_metadata_reference(q)
                    new=oracle.at_reference.expected(bytes(reference),user,state)
                    self.assertEqual(new['signed_status'],0)
                    self.assertEqual(new['after'][0],bytes(reference))
                    self.assertEqual(new['after'][2],state)
                    self.assertEqual(struct.unpack_from('<Q',reference,40)[0],oracle.support.COPY)
                    if pathname==b'/\0':
                        self.assertEqual(oracle.record_from_prediction(oracle.at_reference,new),root_record())

    def test_stat_and_lstat_normalize_only_documented_registers(self):
        for number in (4,6):
            case=oracle.path_reference.fixture('owned-normalization','high-number',nr=oracle.HIGH|number)
            q,_,_=case.before
            expected=bytearray(q);path=struct.unpack_from('<Q',q,24)[0]
            for offset,value in ((0,262),(24,oracle.MASK-99),(32,path),(40,oracle.support.COPY),(64,0 if number==4 else 0x100)):
                struct.pack_into('<Q',expected,offset,value)
            self.assertEqual(oracle.owned_metadata_reference(q),expected)

    def test_newfstatat_preserves_all_fields_except_staging_output(self):
        case=oracle.at_reference.fixture('owned-normalization','at',dirfd=oracle.HIGH|0xffffff9c,flags=oracle.HIGH|0x7900,output=0x40006011)
        q,_,_=case.before;expected=bytearray(q)
        struct.pack_into('<Q',expected,40,oracle.support.COPY)
        self.assertEqual(oracle.owned_metadata_reference(q),expected)


class CompleteIndependentModels(unittest.TestCase):
    def run_variant(self,variant,*,legacy_cwd=False):
        with tempfile.TemporaryDirectory(prefix='owned-stat-root-oracle-') as temporary:
            output=Path(temporary);frozen=time.monotonic_ns()
            rows=oracle.plan(variant)
            if legacy_cwd:
                next(x for x in rows if x['label']=='new-empty-at-fdcwd')['rdx']=oracle.support.COPY+512
            program=oracle.user_program(output/'program',frozen,variant,rows=rows);files={}
            for name,size,stride in (('alpha',2399,37),('beta',3073,43)):
                path=output/(name+'.bin');path.write_bytes(bytes((i*stride+17)&255 for i in range(size)))
                files['/vfs/'+name+'.bin']=dict(payload_path=str(path),size=size)
            initial=pmm.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x300000)
            claimed=pmm.claim_reference.reference(initial)
            wanted=oracle.expected(dict(program=program,files=files),initial,claimed)
            rows=wanted['rows'];self.assertEqual(len(rows),len(oracle.plan(variant)))
            self.assertFalse(any(wanted['vm'].frames))
            self.assertEqual(wanted['vm'].metadata(),claimed['metadata'])
            for call,row in zip(program['plan'],rows,strict=True):
                if 'expected_errno' in call:self.assertEqual(row['signed_result'],call['expected_errno'],call['label'])
                if row['metadata']:
                    self.assertEqual(row['state_before'],row['state_after'])
                if row['metadata'] and row['signed_result']==0:
                    self.assertEqual(row['snapshot'][oracle.GUARD:oracle.GUARD+144],row['stat_record'])
            return rows,program

    def test_output_a_keeps_existing_memory_oracle(self):
        self.run_variant('a')

    def test_output_b_cwd_success_has_complete_snapshot(self):
        rows,program=self.run_variant('b')
        row=next(x for x in rows if x['label']=='new-empty-at-fdcwd')
        call=next(x for x in program['plan'] if x['label']=='new-empty-at-fdcwd')
        self.assertEqual((row['signed_result'],row['metadata_result'],row['copied']),(0,0,144))
        self.assertEqual(row['stat_record'],root_record())
        self.assertEqual(call['snapshot_count'],192)
        self.assertEqual(row['stage_after'][144:],row['legacy_before'][144:])
        repeated=next(x for x in rows if x['label']=='stat-double-leading-slash')
        self.assertEqual(repeated['signed_result'],0)
        self.assertEqual(repeated['copied'],144)
        self.assertEqual(len(repeated['snapshot']),192)

    def test_legacy_output_cwd_record_uses_directory_layout(self):
        rows,_=self.run_variant('b',legacy_cwd=True)
        row=next(x for x in rows if x['label']=='new-empty-at-fdcwd')
        self.assertEqual(row['signed_result'],0)
        self.assertFalse(row['owned_stat'])
        self.assertEqual(row['stat_record'],root_record())

    def test_owned_path_c_keeps_existing_memory_oracle(self):
        self.run_variant('c')

    def test_owned_path_d_cwd_success_has_complete_snapshot(self):
        rows,_=self.run_variant('d')
        row=next(x for x in rows if x['label']=='empty-owned-fdcwd-root')
        self.assertEqual((row['signed_result'],row['metadata_result'],row['copied']),(0,0,144))
        self.assertTrue(row['path_owned'])
        self.assertEqual(row['stat_record'],root_record())
        self.assertEqual(row['snapshot'][oracle.GUARD:oracle.GUARD+144],root_record())


if __name__=='__main__':unittest.main()
