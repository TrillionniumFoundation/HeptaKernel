#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a prepared exec packet and private shadow tables to one joint lease.

This component builds private bytes only. Its input lease remains the sole
authority for all eight frames; the copied snapshots are comparison data.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_joint_bind_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-joint-bind-v1-abi.json'
OLD_AUTHOR=ROOT/'tools/author_disk_init_exec_frame_bind_v1.py'
OLD_AUTHOR_BLOB='bfe1a06dcb212d0ba9591e3c8d8fc453346f76c5'
OLD_BINDER=ROOT/'src/disk_init_exec_frame_bind_v1.hepta'
OLD_BINDER_SHA='2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549'
JOINT=ROOT/'src/disk_init_exec_joint_frames_v1.hepta'
JOINT_SHA='eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5'
PREPARE=ROOT/'src/disk_init_exec_commit_prepare_v1.hepta'
PREPARE_SHA='44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb'
CLAIM=ROOT/'src/disk_init_user_memory_claim.hepta'
CLAIM_SHA='5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7'
SHADOW=ROOT/'src/disk_init_exec_shadow_tables_v1.hepta'
SHADOW_SHA='42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f'
SHADOW_EXPORT='native_disk_init_exec_shadow_tables_v1'
EXPORT='native_disk_init_exec_joint_bind_v1'
PACKET_BYTES,LEASE_BYTES,WORK_BYTES=390704,20480,65536
OUT,RECORDS,PAGES,TABLES,BEFORE,AFTER=20480,20736,24576,49152,57344,61440
MAGIC=int.from_bytes(b'HKXJB001','little')
LEASE_MAGIC=int.from_bytes(b'HKXJS001','little')
PACKET_MAGIC=0x3130504358454b48
PLAN_MAGIC=0x314e4c5058454b48
U64=(1<<64)-1
NX=1<<63
PAGE_SOURCES=(74784,49536,53632,57728,61824,65920)
GENERATED_SOURCES=(U64,U64-1)
HELPERS=('kp_bindings','kp_context_preserved','kp_canonical','kp_frame_valid',
         'kp_nonblock','kp_match','kp_zero','kp_read','kp_mut_word','kp_write')
TABLE_ENTRIES=((0,7,7),(4096,1,5),(4112,0,NX|7),(4128,2,NX|7),
               (4136,3,NX|7),(4144,4,NX|7),(4152,5,NX|7))
ZERO_TABLE_RANGES=((8,4088),(4104,8),(4120,8),(4160,4032))


def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def function(raw,name):
    found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M)
    assert len(found)==1,name
    return found[0]


def parent_helpers():
    raw=OLD_AUTHOR.read_bytes()
    assert git_blob(raw)==OLD_AUTHOR_BLOB
    spec=importlib.util.spec_from_file_location('frozen_frame_bind_author',OLD_AUTHOR)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value.Function,value.view,value.move


def generate():
    old=OLD_BINDER.read_bytes();joint=JOINT.read_bytes()
    prepare=PREPARE.read_bytes();claim=CLAIM.read_bytes();shadow=SHADOW.read_bytes()
    assert sha(old)==OLD_BINDER_SHA and sha(joint)==JOINT_SHA
    assert sha(prepare)==PREPARE_SHA and sha(claim)==CLAIM_SHA
    assert re.fullmatch('[0-9a-f]{64}',SHADOW_SHA) and sha(shadow)==SHADOW_SHA
    assert shadow.splitlines()[0]==b'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf'
    assert shadow.splitlines()[1]==('exports('+SHADOW_EXPORT+')').encode()
    assert b'\nimport ' not in shadow and b'x86.' not in shadow
    Function,view,move=parent_helpers()
    parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n',
           'exports('+EXPORT+')\n',
           'import '+SHADOW_EXPORT+'(u64,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n']
    def add(f):parts.append(f.end())
    def clear(f,w):
        at,n,z=f.c(OUT,'usize'),f.c(WORK_BYTES-OUT,'usize'),f.c(0,'u8')
        f.emit(f'  _ = buffer.fill_range({w},{at},{n},{z})')

    f=Function(EXPORT,'prepare_status:u64,reserve_status:u64,packet:readbuf,bundle:mutbuf','u64')
    valid=f.all([f.eq(f.op('usize','buffer.len','packet'),f.c(PACKET_BYTES,'usize')),
                 f.eq(f.op('usize','buffer.len','bundle'),f.c(WORK_BYTES,'usize'))])
    f.emit(f'  branch {valid} invalidate(prepare_status,reserve_status,packet,bundle) invalid()')
    f.block('invalidate','ps:u64,rs:u64,p:readbuf,w:mutbuf');clear(f,'w')
    good=f.eq('ps',f.c(0))
    f.emit(f'  branch {good} reserved(rs,p,w) forward(ps)')
    f.block('reserved','status:u64,rp:readbuf,rw:mutbuf')
    good=f.eq('status',f.c(0))
    f.emit(f'  branch {good} phase(status,rp,rw) forward(status)')
    f.block('phase','qs:u64,pp:readbuf,pw:mutbuf')
    good=f.eq(f.mr('pw',96),f.c(1))
    f.emit(f'  branch {good} lease(qs,pp,pw) busy()')
    f.block('lease','ls:u64,lp:readbuf,lw:mutbuf')
    lease=view(f,'lw',0,LEASE_BYTES)
    good=f.call('bool','jb_lease',lease);f.emit(f'  _ = loan.end({lease})')
    f.emit(f'  branch {good} packet_check(ls,lp,lw) invalid()')
    f.block('packet_check','cs:u64,cp:readbuf,cw:mutbuf')
    good=f.call('bool','jb_packet','cp')
    f.emit(f'  branch {good} before_binding(cs,cp,cw) io()')
    f.block('before_binding','bs:u64,bp:readbuf,bw:mutbuf')
    old_pmm=view(f,'bp',144320+4096,4096)
    lease_before=view(f,'bw',12288,4096)
    equal=f.call('bool','jb_equal',old_pmm,lease_before)
    f.emit(f'  _ = loan.end({lease_before})');f.emit(f'  _ = loan.end({old_pmm})')
    f.emit(f'  branch {equal} publish(bs,bp,bw) io()')
    f.block('publish','ss:u64,sp:readbuf,sw:mutbuf')
    result=f.call('u64','jb_publish','ss','sp','sw');f.ret(result)
    f.block('forward','code:u64');f.ret('code')
    for name,errno in [('invalid',22),('busy',16),('io',5)]:
        f.block(name);f.ret(f.c((-errno)&U64))
    add(f)

    f=Function('jb_lease','lease:readbuf','bool','read,trap')
    fixed={0:LEASE_MAGIC,8:1,16:8,24:4096,64:1,72:4,80:12587008,88:67108864,
           96:1,104:0,112:0,120:0}
    tests=[f.eq(f.r('lease',at),f.c(value)) for at,value in fixed.items()]
    used=f.r('lease',32);arenas=f.r('lease',40);free=f.r('lease',48)
    tests.extend([f.op('bool','compare.ge',used,f.c(105)),
                  f.op('bool','compare.le',used,f.c(4096)),
                  f.op('bool','compare.gt',arenas,f.c(0)),
                  f.op('bool','compare.le',arenas,f.c(32)),
                  f.op('bool','compare.ge',free,f.c(8)),
                  f.op('bool','compare.le',free,f.c(13311)),
                  f.eq(f.r('lease',56),f.op('u64','int.sub.wrap',free,f.c(8)))])
    pages=[]
    for i in range(8):
        page=f.r('lease',128+8*i);pages.append(page)
        tests.extend([f.op('bool','compare.ge',page,f.c(12587008)),
                      f.op('bool','compare.le',page,f.c(67108864-4096)),
                      f.eq(f.op('u64','bit.and',page,f.c(4095)),f.c(0)),
                      f.op('bool','compare.lt',f.r('lease',192+8*i),arenas)])
        for earlier in pages[:-1]:tests.append(f.op('bool','compare.ne',page,earlier))
    f.ret(f.all(tests));add(f)

    f=Function('jb_tables','lease:readbuf,tables:readbuf','bool','read,trap')
    tests=[]
    for at,index,flags in TABLE_ENTRIES:
        expected=f.op('u64','bit.or',f.r('lease',128+8*index),f.c(flags))
        tests.append(f.eq(f.r('tables',at),expected))
    for at,n in ZERO_TABLE_RANGES:
        tests.append(f.call('bool','kb_zero','tables',f.c(at),f.c(n)))
    f.ret(f.all(tests));add(f)

    f=Function('jb_publish','reserve_status:u64,p:readbuf,w:mutbuf','u64')
    lease=view(f,'w',0,LEASE_BYTES)
    tables=view(f,'w',TABLES,8192,True)
    status=f.call('u64',SHADOW_EXPORT,'reserve_status',lease,tables)
    f.emit(f'  _ = loan.end({tables})');f.emit(f'  _ = loan.end({lease})')
    good=f.eq(status,f.c(0))
    f.emit(f'  branch {good} verify(p,w) failed(w,{status})')
    f.block('verify','vp:readbuf,vw:mutbuf')
    lease=view(f,'vw',0,LEASE_BYTES);tables=view(f,'vw',TABLES,8192)
    good=f.call('bool','jb_tables',lease,tables)
    f.emit(f'  _ = loan.end({tables})');f.emit(f'  _ = loan.end({lease})')
    io=f.c((-5)&U64)
    f.emit(f'  branch {good} materialize(vp,vw) failed(vw,{io})')
    f.block('materialize','mp:readbuf,mw:mutbuf')
    for i,source in enumerate(PAGE_SOURCES):
        move(f,'mp',source,'mw',PAGES+4096*i,4096)
    for i,source in enumerate(PAGE_SOURCES+GENERATED_SOURCES):
        for field,value in [(0,f.c(i)),(8,f.mr('mw',128+8*i)),
                            (16,f.c(source)),(24,f.c(PAGES+4096*i))]:
            f.w('mw',RECORDS+32*i+field,value)
    move(f,'mw',12288,'mw',BEFORE,4096)
    move(f,'mw',16384,'mw',AFTER,4096)
    fixed={8:1,16:WORK_BYTES,24:PACKET_BYTES,32:LEASE_BYTES,40:WORK_BYTES-OUT,
           48:8,56:4096,64:1,72:0,80:0,168:RECORDS,176:PAGES,
           184:BEFORE,192:AFTER,200:12288,208:16384,216:0,224:1,
           232:6,240:2,248:0}
    for at,value in fixed.items():f.w('mw',OUT+at,f.c(value))
    for at,source in [(88,32),(96,40),(104,48),(112,56)]:
        f.w('mw',OUT+at,f.mr('mw',source))
    for at,source in [(120,48),(128,56),(136,64),(144,72),(152,80),(160,88)]:
        f.w('mw',OUT+at,f.r('mp',source))
    f.w('mw',OUT,f.c(MAGIC))
    f.ret(f.c(0))
    f.block('failed','fw:mutbuf,code:u64');clear(f,'fw');f.ret('code')
    add(f)

    inverse={}
    original=function(old,'xb_packet')
    transformed=original.replace(b'xb_',b'jb_').replace(b'kb_',b'jk_')
    assert transformed.replace(b'jb_',b'xb_').replace(b'jk_',b'kb_')==original
    inverse['frame_bind.xb_packet']=sha(original);parts.append(transformed.decode())
    original=function(joint,'xj_equal')
    transformed=original.replace(b'xj_equal',b'jb_equal')
    assert transformed.replace(b'jb_equal',b'xj_equal')==original
    inverse['joint_frames.xj_equal']=sha(original);parts.append(transformed.decode())
    for name in HELPERS:
        original=function(prepare,name)
        transformed=original.replace(b'kp_',b'jk_')
        assert transformed.replace(b'jk_',b'kp_')==original
        inverse[name]=sha(original);parts.append(transformed.decode())
    original=function(claim,'um_copy')
    transformed=original.replace(b'um_copy',b'jb_copy')
    assert transformed.replace(b'jb_copy',b'um_copy')==original
    inverse['um_copy']=sha(original);parts.append(transformed.decode())
    source=''.join(parts).replace('xb_','jb_').replace('kb_','jk_').encode()
    # xr/xj local SSA names in the retained equal helper are intentionally exact.
    assert source.count(b'\nimport ')==1 and source.count(b'\nfn ')==17
    assert b'x86.' not in source and b'xb_' not in source and b'kb_' not in source
    assert len(inverse)==13
    # Check complete emitted bytes, after all private symbol and SSA renaming.
    assert function(source,'jb_packet').replace(b'jb_',b'xb_').replace(b'jk_',b'kb_')==function(old,'xb_packet')
    assert function(source,'jb_equal').replace(b'jb_equal',b'xj_equal')==function(joint,'xj_equal')
    for name in HELPERS:
        assert function(source,name.replace('kp_','jk_')).replace(b'jk_',b'kp_')==function(prepare,name)
    assert function(source,'jb_copy').replace(b'jb_copy',b'um_copy')==function(claim,'um_copy')
    return source,inverse


def contract(source,inverse):
    return dict(schema='heptakernel.disk-init-exec-joint-bind-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),
        profile='hepta.hia.program.disjoint.v1',export=EXPORT,result='u64',
        parameters=['u64','u64','readbuf','mutbuf'],machine_argument_words=6,
        exact_descriptor_bytes=[PACKET_BYTES,WORK_BYTES],
        current_status_arguments=['prepare_status','reserve_status'],
        ordinary_import=dict(name=SHADOW_EXPORT,parameters=['u64','readbuf','mutbuf'],
            exact_descriptor_bytes=[LEASE_BYTES,8192],machine_argument_words=5,
            result='u64',source=str(SHADOW.relative_to(ROOT)),source_sha256=SHADOW_SHA),
        packet_readonly=True,authoritative_lease_interval=[0,LEASE_BYTES],
        writable_interval=[OUT,WORK_BYTES-OUT],output_ready_magic=MAGIC,
        output_ready_ascii='HKXJB001',
        regions=dict(header=[OUT,256],records=[RECORDS,256],zero_padding=[20992,3584],
            pages=[PAGES,32768],shadow_user_pd=[TABLES,4096],shadow_user_pt=[TABLES+4096,4096],
            bound_before_snapshot=[BEFORE,4096],bound_after_snapshot=[AFTER,4096]),
        lease=dict(source=str(JOINT.relative_to(ROOT)),source_sha256=JOINT_SHA,
            magic=LEASE_MAGIC,magic_ascii='HKXJS001',version=1,count=8,purpose=4,
            phase=1,physical_pages_offset=128,arena_indices_offset=192),
        page_order=['stack','code','data0','data1','data2','data3','shadow_user_pd','shadow_user_pt'],
        packet_page_offsets=list(PAGE_SOURCES),
        generated_page_record_tags=list(GENERATED_SOURCES),
        generated_tags_are_not_packet_offsets=True,
        record_bytes=32,
        record_fields=['page_index','lease_physical_address','packet_offset_or_generated_tag','bundle_payload_offset'],
        before_pmm_binding=dict(packet=[148416,4096],authoritative_lease=[12288,4096],
            all_bytes_equal_required=True,current_official_metadata_validated=False),
        table_binding=dict(provider_consumes_same_current_reserve_status=True,
            provider_called_once_only_after_all_input_checks=True,
            complete_8192_bytes_revalidated=True,
            nonzero_entries=[dict(table_offset=at,lease_page_index=i,flags=flags)
                             for at,i,flags in TABLE_ENTRIES],
            zero_ranges=[list(x) for x in ZERO_TABLE_RANGES],
            future_parent='PDPT[1]',future_parent_target_lease_page_index=6,
            private_buffer_only=True),
        retained_helpers=dict(parent_author=str(OLD_AUTHOR.relative_to(ROOT)),
            parent_author_git_blob=OLD_AUTHOR_BLOB,
            packet_source=str(OLD_BINDER.relative_to(ROOT)),packet_sha256=OLD_BINDER_SHA,
            equality_source=str(JOINT.relative_to(ROOT)),equality_sha256=JOINT_SHA,
            prepare_source=str(PREPARE.relative_to(ROOT)),prepare_sha256=PREPARE_SHA,
            claim_source=str(CLAIM.relative_to(ROOT)),claim_sha256=CLAIM_SHA,
            inverse_function_sha256=inverse),
        preconditions=[
            'Both status scalars are complete current returns from actual prepare and joint reserve calls; READY or old status cannot substitute for them.',
            'The packet is the same complete private allocation written by current successful prepare; its old-context fields are not new physical frame identities.',
            'Joint reserve wrote directly into bundle[0:20480]. This is the unique authoritative lease in one exclusive nonreentrant interval; copied receipts may not be consumed.',
            'The actual admitted pool and official PMM provenance, stable resident disjoint roots, BSP/async/DMA exclusion and linear lease lifetime remain caller obligations.',
            'The same actual PMM before bytes described the prepared old context and the joint reserve input. The complete copied before/after bytes are comparison data, never another authority.',
            'On refusal the caller retains the same PRIVATE_READY lease and invokes the original joint abort contract. This binder neither aborts nor consumes the lease.',
            'Before any publication a future joint current-context gate must revalidate live official PMM against the authoritative after state and all other old context obligations.',
            'The future terminal must hand off this same authoritative eight-frame lease, materialize all eight pages under actual physical provenance, own all failure cleanup after handoff, and establish topology, alias, TLB, old-resource and syscall-frame obligations.'],
        guarantees=dict(invalid_extents_zero_payload_access=True,
            accepted_extents_clear_entire_output_before_status_or_payload_validation=True,
            full_width_nonzero_prepare_status_forwarded=True,
            full_width_nonzero_reserve_status_forwarded=True,
            full_width_nonzero_shadow_status_forwarded=True,
            all_paths_preserve_entire_authoritative_lease=True,all_paths_preserve_entire_packet=True,
            accepted_extent_refusals_leave_output_zero=True,no_frame_address_from_old_context=True,
            six_complete_packet_pages_and_two_complete_shadow_pages=True,
            ready_last=True,binding_success_does_not_consume_lease=True,
            no_current_official_pmm_validation=True,old_context_page_fields_unchanged=True),
        failures=dict(invalid_extent_or_lease=-22,non_private_lease=-16,
            invalid_packet_or_before_binding_or_shadow_bytes=-5),
        actual_composed_caller='UNQUALIFIED',complete_graph_stack='UNQUALIFIED',
        hardware_publications=0,physical_frame_accesses=0,subject_executions=0,guest_executions=0,
        default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true')
    a=p.parse_args()
    raw,inverse=generate();abi=(json.dumps(contract(raw,inverse),indent=2,sort_keys=True)+'\n').encode()
    if a.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    else:
        assert not SOURCE.exists() and not ABI.exists()
        SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    print(json.dumps(dict(status='SOURCE_BOUND',source_bytes=len(raw),source_sha256=sha(raw),
        retained_exact_helpers=len(inverse),ordinary_imports=1,
        subject_executions=0,guest_executions=0)))


if __name__=='__main__':main()
