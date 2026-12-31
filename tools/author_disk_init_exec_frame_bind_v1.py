#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a current private exec packet to one authoritative six-frame lease.

This ordinary component copies data into a private plan. It does not publish
hardware, validate current official PMM state, consume a lease, or free frames.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_frame_bind_v1.hepta'
ABI=ROOT/'compatibility/disk-init-exec-frame-bind-v1-abi.json'
PREPARE=ROOT/'src/disk_init_exec_commit_prepare_v1.hepta'
CLAIM=ROOT/'src/disk_init_user_memory_claim.hepta'
PREPARE_SHA='44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb'
CLAIM_SHA='5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7'
EXPORT='native_disk_init_exec_frame_bind_v1'
PACKET_BYTES=390704
LEASE_BYTES=20480
WORK_BYTES=57344
OUT=20480
RECORDS=20736
PAGES=24576
BEFORE=49152
AFTER=53248
MAGIC=int.from_bytes(b'HKXFB001','little')
LEASE_MAGIC=int.from_bytes(b'HKXRS001','little')
PACKET_MAGIC=0x3130504358454b48
PLAN_MAGIC=0x314e4c5058454b48
PAGE_SOURCES=(74784,49536,53632,57728,61824,65920)
HELPERS=('kp_bindings','kp_context_preserved','kp_canonical','kp_frame_valid',
         'kp_nonblock','kp_match','kp_zero','kp_read','kp_mut_word','kp_write')


def sha(raw):return hashlib.sha256(raw).hexdigest()


def function(raw,name):
    found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',raw,re.M)
    assert len(found)==1,name
    return found[0]


class Function:
    def __init__(self,name,args,result,effects='read,write,trap'):
        self.lines=[f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)',
                    f'block start({args})']
        self.counter=0
    def emit(self,line):self.lines.append(line)
    def v(self,kind,expression):
        self.counter+=1;n=f'xb_v{self.counter}'
        self.emit(f'  {n}:{kind} = {expression}');return n
    def c(self,value,kind='u64'):
        return self.v(kind,'const() '+json.dumps({'value':value},separators=(',',':')))
    def op(self,kind,operation,*args):
        return self.v(kind,operation+'('+','.join(args)+')')
    def call(self,kind,name,*args):
        return self.v(kind,'call('+','.join(args)+') '+json.dumps({'function':name},separators=(',',':')))
    def r(self,p,at):return self.call('u64','kb_read',p,self.c(at))
    def mr(self,p,at):return self.call('u64','kb_mut_word',p,self.c(at))
    def w(self,p,at,value):return self.call('u32','kb_write',p,self.c(at),value)
    def eq(self,a,b):return self.op('bool','compare.eq',a,b)
    def all(self,tests):
        result=self.c(True,'bool')
        for value in tests:result=self.op('bool','bool.and',result,value)
        return result
    def block(self,name,args=''):self.emit(f'block {name}({args})')
    def ret(self,value):self.emit(f'  ret({value})')
    def end(self):return '\n'.join(self.lines+['end'])+'\n'


def view(f,root,at,count,mutable=False):
    return f.op('mutbuf' if mutable else 'readbuf',
                'borrow.mut_range' if mutable else 'borrow.read_range',
                root,f.c(at,'usize'),f.c(count,'usize'))


def move(f,root,at,target,dest,count):
    source=view(f,root,at,count)
    output=view(f,target,dest,count,True)
    f.call('u64','xb_copy',source,output)
    f.emit(f'  _ = loan.end({output})')
    f.emit(f'  _ = loan.end({source})')


def generate():
    prepare=PREPARE.read_bytes();claim=CLAIM.read_bytes()
    assert sha(prepare)==PREPARE_SHA
    assert sha(claim)==CLAIM_SHA
    parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n',
           'exports('+EXPORT+')\n']
    def add(f):parts.append(f.end())
    f=Function(EXPORT,'prepare_status:u64,reserve_status:u64,packet:readbuf,bundle:mutbuf','u64')
    valid=f.all([f.eq(f.op('usize','buffer.len','packet'),f.c(PACKET_BYTES,'usize')),
                 f.eq(f.op('usize','buffer.len','bundle'),f.c(WORK_BYTES,'usize'))])
    f.emit(f'  branch {valid} invalidate(prepare_status,reserve_status,packet,bundle) invalid()')
    f.block('invalidate','ps:u64,rs:u64,p:readbuf,w:mutbuf')
    at,n,z=f.c(OUT,'usize'),f.c(WORK_BYTES-OUT,'usize'),f.c(0,'u8')
    f.emit(f'  _ = buffer.fill_range(w,{at},{n},{z})')
    good=f.eq('ps',f.c(0))
    f.emit(f'  branch {good} reserved(rs,p,w) forward(ps)')
    f.block('reserved','status:u64,rp:readbuf,rw:mutbuf')
    good=f.eq('status',f.c(0))
    f.emit(f'  branch {good} phase(rp,rw) forward(status)')
    f.block('phase','pp:readbuf,pw:mutbuf')
    good=f.eq(f.mr('pw',96),f.c(1))
    f.emit(f'  branch {good} lease(pp,pw) busy()')
    f.block('lease','lp:readbuf,lw:mutbuf')
    lease=view(f,'lw',0,LEASE_BYTES)
    good=f.call('bool','xb_lease',lease)
    f.emit(f'  _ = loan.end({lease})')
    f.emit(f'  branch {good} packet_check(lp,lw) invalid()')
    f.block('packet_check','cp:readbuf,cw:mutbuf')
    good=f.call('bool','xb_packet','cp')
    f.emit(f'  branch {good} publish(cp,cw) io()')
    f.block('publish','bp:readbuf,bw:mutbuf')
    result=f.call('u64','xb_publish','bp','bw')
    f.ret(result)
    f.block('forward','code:u64');f.ret('code')
    for name,errno in [('invalid',22),('busy',16),('io',5)]:
        f.block(name);f.ret(f.c((-errno)%(1<<64)))
    add(f)

    f=Function('xb_packet','p:readbuf','bool','read,trap')
    fixed={0:PACKET_MAGIC,8:1,16:PACKET_BYTES,24:122880,32:160,40:65440,
           96:0,104:0,112:0,120:0,128:0,136:0,144:0,152:7,
           13440:PLAN_MAGIC,13448:1,13456:13184,13464:65440,
           13544:0,13552:0,13560:3}
    tests=[f.eq(f.r('p',at),f.c(value)) for at,value in fixed.items()]
    for at in range(160,256,8):tests.append(f.eq(f.r('p',at),f.c(0)))
    for left,right in [(48,13488),(64,13472),(72,13480),(80,13496),(88,13512)]:
        tests.append(f.eq(f.r('p',left),f.r('p',right)))
    old=f.r('p',48)
    tests.append(f.op('bool','compare.lt',old,f.c((1<<64)-1)))
    tests.append(f.eq(f.r('p',56),f.op('u64','int.add.wrap',old,f.c(1))))
    tests.append(f.call('bool','kb_bindings','p'))
    f.ret(f.all(tests));add(f)

    f=Function('xb_lease','lease:readbuf','bool','read,trap')
    fixed={0:LEASE_MAGIC,8:1,16:6,24:4096,64:1,72:3,80:12587008,88:67108864,
           96:1,104:0,112:0,120:0,224:0,232:0,240:0,248:0}
    tests=[f.eq(f.r('lease',at),f.c(value)) for at,value in fixed.items()]
    used=f.r('lease',32);arenas=f.r('lease',40);free=f.r('lease',48)
    tests.extend([f.op('bool','compare.ge',used,f.c(32)),
                  f.op('bool','compare.le',used,f.c(4096)),
                  f.op('bool','compare.gt',arenas,f.c(0)),
                  f.op('bool','compare.le',arenas,f.c(512)),
                  f.op('bool','compare.ge',free,f.c(6)),
                  f.eq(f.r('lease',56),f.op('u64','int.sub.wrap',free,f.c(6)))])
    pages=[]
    for i in range(6):
        page=f.r('lease',128+8*i);pages.append(page)
        tests.extend([f.op('bool','compare.ge',page,f.c(12587008)),
                      f.op('bool','compare.le',page,f.c(67108864-4096)),
                      f.eq(f.op('u64','bit.and',page,f.c(4095)),f.c(0)),
                      f.op('bool','compare.lt',f.r('lease',176+8*i),arenas)])
        for earlier in pages[:-1]:tests.append(f.op('bool','compare.ne',page,earlier))
    f.ret(f.all(tests));add(f)

    f=Function('xb_publish','p:readbuf,w:mutbuf','u64')
    for i,source in enumerate(PAGE_SOURCES):
        move(f,'p',source,'w',PAGES+4096*i,4096)
        for field,value in [(0,f.c(i)),(8,f.mr('w',128+8*i)),
                            (16,f.c(source)),(24,f.c(PAGES+4096*i))]:
            f.w('w',RECORDS+32*i+field,value)
    move(f,'w',12288,'w',BEFORE,4096)
    move(f,'w',16384,'w',AFTER,4096)
    fixed={8:1,16:WORK_BYTES,24:PACKET_BYTES,32:LEASE_BYTES,40:WORK_BYTES-OUT,
           48:6,56:4096,64:1,72:0,80:0,168:RECORDS,176:PAGES,
           184:BEFORE,192:AFTER,200:12288,208:16384,216:0,224:1,
           232:0,240:0,248:0}
    for at,value in fixed.items():f.w('w',OUT+at,f.c(value))
    for at,source in [(88,32),(96,40),(104,48),(112,56)]:
        f.w('w',OUT+at,f.mr('w',source))
    for at,source in [(120,48),(128,56),(136,64),(144,72),(152,80),(160,88)]:
        f.w('w',OUT+at,f.r('p',source))
    f.w('w',OUT,f.c(MAGIC))
    f.ret(f.c(0));add(f)

    inverse={}
    for name in HELPERS:
        original=function(prepare,name)
        transformed=original.replace(b'kp_',b'kb_')
        assert transformed.replace(b'kb_',b'kp_')==original
        inverse[name]=sha(original)
        parts.append(transformed.decode())
    original=function(claim,'um_copy')
    transformed=original.replace(b'um_copy',b'xb_copy')
    assert transformed.replace(b'xb_copy',b'um_copy')==original
    inverse['um_copy']=sha(original)
    parts.append(transformed.decode())
    source=''.join(parts).encode()
    assert b'\nimport ' not in source and b'x86.' not in source
    return source,inverse


def contract(source,inverse):
    return dict(schema='heptakernel.disk-init-exec-frame-bind-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),
        profile='hepta.hia.program.disjoint.v1',export=EXPORT,result='u64',
        parameters=['u64','u64','readbuf','mutbuf'],machine_argument_words=6,
        current_status_arguments=['prepare_status','reserve_status'],
        exact_descriptor_bytes=[PACKET_BYTES,WORK_BYTES],
        packet_readonly=True,authoritative_lease_interval=[0,LEASE_BYTES],
        writable_interval=[OUT,WORK_BYTES-OUT],output_ready_magic=MAGIC,
        regions=dict(header=[OUT,256],records=[RECORDS,192],pages=[PAGES,24576],
                     bound_before_snapshot=[BEFORE,4096],bound_after_snapshot=[AFTER,4096]),
        page_order=['stack','code','data0','data1','data2','data3'],
        packet_page_offsets=list(PAGE_SOURCES),record_bytes=32,
        record_fields=['page_index','lease_physical_address','packet_source_offset','bundle_payload_offset'],
        retained_helpers=dict(prepare_source=str(PREPARE.relative_to(ROOT)),prepare_sha256=PREPARE_SHA,
                              claim_source=str(CLAIM.relative_to(ROOT)),claim_sha256=CLAIM_SHA,
                              inverse_function_sha256=inverse),
        preconditions=[
            'Both status scalars are complete current returns from the actual prepare and reserve calls, not saved status, low bits, or inferred READY.',
            'The packet is the same complete allocation written by the current successful prepare; it remains stable and private.',
            'The reserve call wrote directly through bundle[0:20480], which is the unique authoritative lease. No copied work image may be consumed as another lease.',
            'The original admitted pool, live official metadata, and single exclusive nonreentrant ownership interval remain the actual reserve caller obligations.',
            'The bundle and packet are resident, stable, disjoint roots. The prepared before/after context still describes the old live context.',
            'The copied PMM before/after bytes are read-only comparison data. They are not another lease or proof of current official metadata.',
            'On a binding refusal the reserve caller retains PRIVATE_READY ownership and uses the original abort contract when that reserve actually succeeded.',
            'The future terminal must compare this plan with the same authoritative lease, revalidate actual official PMM using the original handoff, and take responsibility for all cleanup and lifetime after handoff.'],
        guarantees=dict(invalid_extents_zero_payload_access=True,
                        accepted_extents_clear_entire_output_before_status_or_payload_validation=True,
                        full_width_nonzero_prepare_status_forwarded=True,
                        full_width_nonzero_reserve_status_forwarded=True,
                        all_paths_preserve_entire_authoritative_lease=True,
                        all_paths_preserve_entire_packet=True,
                        no_physical_addresses_derived_from_old_context=True,
                        six_full_pages_copied=True,ready_last=True,
                        binding_success_does_not_consume_lease=True,
                        no_current_official_pmm_validation=True,
                        old_context_page_fields_unchanged=True),
        failures=dict(invalid_extent_or_lease=-22,non_private_lease=-16,invalid_packet=-5),
        shadow_page_table_owner='SEPARATE_AND_UNIMPLEMENTED',
        actual_composed_caller='UNQUALIFIED',complete_graph_stack='UNQUALIFIED',
        hardware_publications=0,physical_frame_accesses=0,subject_executions=0,guest_executions=0,
        default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    raw,inverse=generate();abi=(json.dumps(contract(raw,inverse),indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==raw and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(raw);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',source_bytes=len(raw),source_sha256=sha(raw),
                         retained_exact_helpers=len(inverse),subject_executions=0,guest_executions=0)))


if __name__=='__main__':main()
