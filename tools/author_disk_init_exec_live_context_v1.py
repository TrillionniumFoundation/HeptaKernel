#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Emit the read-only current-context boundary after private exec reservation."""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path
from author_disk_init_exec_commit_prepare_v1 import Function
if sys.flags.optimize or not __debug__:
    raise SystemExit('Live context generation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
EXPORT='native_disk_init_exec_live_context_v1'
PARENT='src/disk_init_exec_commit_prepare_v1.hepta'
PARENT_SHA='44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb'
SOURCE='src/disk_init_exec_live_context_v1.hepta'
ABI='compatibility/disk-init-exec-live-context-v1-abi.json'
PACKET=132096
BEFORE=PACKET+144320
AFTER=PACKET+267200
PRESERVED=((0,70112),(70880,79112),(79136,119040),(119104,122880))
HELPERS=('kp_read','kp_match','kp_context_preserved')
def F(name,args,result):return Function(name,args,result,'read,trap')
def generate():
    original=(ROOT/PARENT).read_bytes()
    assert hashlib.sha256(original).hexdigest()==PARENT_SHA
    parts=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+EXPORT+')\n']
    def add(f):parts.append(f.end())
    f=F(EXPORT,'current_status:u64,context:readbuf,workspace:readbuf','u64')
    shape=f.all([f.eq(f.op('usize','buffer.len',r),f.c(n,'usize')) for r,n in [('context',122880),('workspace',522800)]])
    f.emit(f'  branch {shape} status(current_status,context,workspace) invalid()')
    f.block('status','s:u64,c:readbuf,w:readbuf');good=f.eq('s',f.c(0))
    f.emit(f'  branch {good} phase(c,w) nonzero(s)')
    f.block('nonzero','ns:u64');negative=f.op('bool','compare.ge','ns',f.c(1<<63))
    f.emit(f'  branch {negative} forward(ns) protocol()')
    f.block('phase','pc:readbuf,pw:readbuf');private=f.eq(f.read('pw',96),f.c(1))
    f.emit(f'  branch {private} header(pc,pw) busy()')
    f.block('header','hc:readbuf,hw:readbuf');good=f.call('bool','ecv_header','hw')
    f.emit(f'  branch {good} snapshots(hc,hw) io()')
    f.block('snapshots','sc:readbuf,sw:readbuf');good=f.call('bool','ecv_snapshots','sw')
    f.emit(f'  branch {good} preservation(sc,sw) io()')
    f.block('preservation','kc:readbuf,kw:readbuf')
    packet=f.op('readbuf','borrow.read_range','kw',f.c(PACKET,'usize'),f.c(390704,'usize'))
    good=f.call('bool','kp_context_preserved',packet);f.emit(f'  _ = loan.end({packet})')
    f.emit(f'  branch {good} current(kc,kw) io()')
    f.block('current','cc:readbuf,cw:readbuf');good=f.call('bool','ecv_current','cc','cw')
    f.emit(f'  branch {good} okay() stale()')
    f.block('forward','code:u64');f.ret('code')
    for name,value in [('okay',0),('invalid',-22),('protocol',-71),('busy',-16),('io',-5),('stale',-11)]:
        f.block(name);f.ret(f.c(value%(1<<64)))
    add(f)
    fixed={0:int.from_bytes(b'HKXRS001','little'),8:1,16:6,24:4096,64:1,72:3,80:12587008,88:67108864,96:1,
           20480:int.from_bytes(b'HKXFB001','little'),20488:1,20496:57344,20504:390704,20512:20480,
           20528:6,20536:4096,20544:1,20552:0,20560:0,20704:1,
           57344:int.from_bytes(b'HKXTC001','little'),57352:1,57360:7,57368:0,57376:0,57384:0,
           57392:(1<<64)-1,57400:0}
    packet_fixed={0:0x3130504358454b48,8:1,16:390704,24:122880,32:160,40:65440,
                  96:0,104:0,112:0,120:0,128:0,136:0,144:0,152:7}
    fixed.update({PACKET+at:v for at,v in packet_fixed.items()})
    f=F('ecv_header','w:readbuf','bool');f.ret(f.all([f.eq(f.read('w',at),f.c(v)) for at,v in fixed.items()]));add(f)
    f=F('ecv_snapshots','w:readbuf','bool')
    checks=[f.call('bool','kp_match','w',f.c(a),f.c(b),f.c(4096)) for a,b in [(12288,BEFORE+4096),(12288,49152),(16384,53248)]]
    f.ret(f.all(checks));add(f)
    f=F('ecv_current','c:readbuf,w:readbuf','bool');zero=f.c(0);f.emit(f'  jump loop(c,w,{zero})')
    f.block('loop','lc:readbuf,lw:readbuf,li:u64');more=f.op('bool','compare.lt','li',f.c(122880))
    f.emit(f'  branch {more} choose(lc,lw,li) yes()')
    f.block('choose','ac:readbuf,aw:readbuf,ai:u64')
    metadata=f.all([f.op('bool','compare.ge','ai',f.c(4096)),f.op('bool','compare.lt','ai',f.c(8192))])
    f.emit(f'  branch {metadata} allocated(ac,aw,ai) unchanged(ac,aw,ai)')
    f.block('allocated','mc:readbuf,mw:readbuf,mi:u64')
    offset=f.op('u64','int.add.wrap',f.c(16384),f.op('u64','int.sub.wrap','mi',f.c(4096)))
    f.emit(f'  jump compare(mc,mw,mi,{offset})')
    f.block('unchanged','uc:readbuf,uw:readbuf,ui:u64');offset=f.op('u64','int.add.wrap',f.c(BEFORE),'ui')
    f.emit(f'  jump compare(uc,uw,ui,{offset})')
    f.block('compare','bc:readbuf,bw:readbuf,bi:u64,wi:u64')
    live=f.call('u64','kp_read','bc','bi');expected=f.call('u64','kp_read','bw','wi');same=f.eq(live,expected)
    next_at=f.op('u64','int.add.wrap','bi',f.c(8));f.emit(f'  branch {same} loop(bc,bw,{next_at}) no()')
    f.block('yes');f.ret(f.c(True,'bool'));f.block('no');f.ret(f.c(False,'bool'));add(f)
    retained={}
    for name in HELPERS:
        found=re.findall(rb'^fn '+name.encode()+rb'\([\s\S]*?^end\n',original,re.M);assert len(found)==1
        parts.append(found[0].decode());retained[name]=hashlib.sha256(found[0]).hexdigest()
    raw=''.join(parts).encode()
    assert b'\nimport ' not in raw and b'x86.' not in raw and b'buffer.store' not in raw and b'effects(read,write' not in raw
    return raw,retained,fixed
def contract(raw,retained,fixed):
    return dict(schema='heptakernel.disk-init-exec-live-context-abi.v1',source=SOURCE,source_sha256=hashlib.sha256(raw).hexdigest(),
      export=EXPORT,profile='hepta.hia.program.disjoint.v1',parameters=['u64','readbuf','readbuf'],result='u64',effects=['read','trap'],
      machine_argument_words=5,exact_root_bytes=[122880,522800],
      current_status='Full current successful pathname prepare/reserve/bind return; observations never substitute.',
      live_context_before_workspace_offset=BEFORE,live_context_after_workspace_offset=AFTER,
      official_pmm_interval=[4096,8192],authoritative_lease_after_interval=[16384,20480],
      unchanged_live_intervals=[[0,4096],[8192,122880]],packet_context_preserved_intervals=[list(x) for x in PRESERVED],
      permitted_future_context_publication_intervals=[[70112,70880],[79112,79136],[119040,119104]],
      exact_header_fields={str(k):v for k,v in fixed.items()},
      errors=dict(invalid_extent=-22,unexpected_positive_status=-71,non_private_lease=-16,inconsistent_packet_or_snapshots=-5,changed_live_context=-11),
      retained_parent_source=PARENT,retained_parent_sha256=PARENT_SHA,retained_helpers=retained,
      preconditions=['The actual successful path-reserve call wrote this same exclusive workspace and authoritative lease.',
       'Current live context and workspace remain resident, stable and disjoint under the same nonreentrant owner.',
       'Full packet and six-frame admission belongs to the original producers; this checker only binds the context boundary.',
       'Original reserve handoff must revalidate the same pool, official metadata and authoritative lease before ownership transfer.',
       'Raw frame, shadow tables, physical materialization and publication ordering require their own contracts.'],
      guarantees=dict(no_payload_access_before_exact_extents=True,nonzero_status_before_payload=True,all_inputs_preserved=True,
       all_live_context_bytes_compared=True,new_pmm_metadata_not_replaced_by_old_packet=True,original_packet_preservation_helper_retained=True),
      physical_frame_accesses=0,hardware_publications=0,guest_executions=0,default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');a=p.parse_args()
    raw,retained,fixed=generate();abi=(json.dumps(contract(raw,retained,fixed),sort_keys=True,indent=2)+'\n').encode()
    if a.check:assert (ROOT/SOURCE).read_bytes()==raw and (ROOT/ABI).read_bytes()==abi
    else:
        for name,body in [(SOURCE,raw),(ABI,abi)]:
            path=ROOT/name;path.parent.mkdir(parents=True,exist_ok=True)
            with path.open('xb') as f:f.write(body)
    print(json.dumps(dict(status='PASS',source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),exact_retained_helpers=len(retained),subject_executions=0)))
if __name__=='__main__':main()
