#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Version the full usercopy planner for an explicit committed current MM.

The original module, ABI and default pins remain unchanged. This generator
preserves the entire legacy implementation through an exact inverse, adds an
explicit schema dispatch, and calls the real new ordinary ownership provider.
It authors no machine code and performs no physical access or publication.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from author_disk_init_usercopy_plan import Text, functions
from author_disk_init_current_mm_ownership_v1 import unique_block_parameters

ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'src/disk_init_usercopy_plan.hepta'
ORIGINAL_SHA='0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe'
SOURCE=ROOT/'src/disk_init_current_mm_usercopy_plan_v1.hepta'
ABI=ROOT/'compatibility/disk-init-current-mm-usercopy-plan-v1-abi.json'
EXPORT='native_disk_init_current_mm_usercopy_plan_v1'
OLD_EXPORT='native_disk_init_usercopy_plan'
PROVIDER='native_disk_init_current_mm_ownership_v1'
CONFIG_MAGIC=int.from_bytes(b'HKXMC001','little')
PUBLICATION_MAGIC=int.from_bytes(b'HKXMR001','little')
PLAN_MAGIC=int.from_bytes(b'HKUCP002','little')
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def replace(raw,old,new,count=1):
    old=old.encode() if isinstance(old,str) else old
    new=new.encode() if isinstance(new,str) else new
    assert raw.count(old)==count,(old,raw.count(old),count)
    return raw.replace(old,new)


def renamed(raw,name,new):
    return replace(raw,'fn '+name+'(','fn '+new+'(')


def dispatch():
    t=Text()
    t.line('fn '+EXPORT+'(request:readbuf,owners:readbuf,plan:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(request:readbuf,owners:readbuf,plan:mutbuf)')
    size=t.op('usize','buffer.len','owners')
    ok=t.op('bool','compare.eq',size,t.c(65600,'usize'))
    t.line('  branch '+ok+' schema(request,owners,plan) legacy(request,owners,plan)')
    t.line('block schema(q:readbuf,o:readbuf,p:mutbuf)')
    new=t.eq(t.read('o',0),CONFIG_MAGIC)
    t.line('  branch '+new+' current(q,o,p) legacy(q,o,p)')
    t.line('block current(q:readbuf,o:readbuf,p:mutbuf)')
    t.line('  ret('+t.call('u64','mx_entry','q','o','p')+')')
    t.line('block legacy(q:readbuf,o:readbuf,p:mutbuf)')
    t.line('  ret('+t.call('u64','mx_legacy_plan','q','o','p')+')')
    t.line('end')
    return t.text()


def owner_record_block():
    t=Text()
    t.line('block current_record(current:readbuf)')
    checks=[t.eq(t.read('current',10256),2)]
    for record,config in [(10312,32),(10320,40),(10328,48),(10336,56)]:
        checks.append(t.op('bool','compare.eq',t.read('current',record),t.read('current',config)))
    checks.append(t.op('bool','compare.ge',t.read('current',272),t.read('current',10304)))
    t.line('  branch '+t.all(checks)+' ownership(current) no()')
    return t.text()


def exec_history_blocks():
    t=Text()
    t.line('block current_history(hx:readbuf)')
    recent=t.eq(t.read('hx',328),59)
    t.line('  branch '+recent+' exec_state(hx) history(hx)')
    t.line('block exec_state(ex:readbuf)')
    checks=[t.op('bool','compare.eq',t.read('ex',272),t.read('ex',10304))]
    for at in (304,320,336,344): checks.append(t.eq(t.read('ex',at),0))
    t.line('  ret('+t.all(checks)+')')
    return t.text()


def compose():
    original=ORIGINAL.read_bytes();assert sha(original)==ORIGINAL_SHA
    fns=functions(original)
    old_header=original[:original.index(b'fn ')]
    legacy=replace(original[len(old_header):],'fn '+OLD_EXPORT+'(','fn mx_legacy_plan(')
    added=[];changes=[]

    def clone(name,new,edits=()):
        original_fn=fns[name];raw=renamed(original_fn,name,new)
        evidence=[]
        for before,after,count,why in edits:
            raw=replace(raw,before,after,count)
            evidence.append(dict(before=before,after=after,count=count,reason=why))
        added.append(raw)
        changes.append(dict(original_function=name,new_function=new,
            original_sha256=sha(original_fn),derived_sha256=sha(raw),edits=evidence))
        return raw

    clone(OLD_EXPORT,'mx_entry',[
      ('{"function":"uc_owners"}','{"function":"mx_owners"}',1,'Admit the explicit committed owner set.'),
      ('{"function":"uc_page"}','{"function":"mx_page"}',2,'Resolve the current six user frames.'),
      ('{"function":"uc_publish"}','{"function":"mx_publish"}',2,'Publish an explicit version-two plan.')])

    owners=clone('uc_owners','mx_owners',[
      ('{"function":"ac_config"}','{"function":"mx_config"}',1,'Explicit HKXMC001 configuration.'),
      ('{"function":"ac_state"}','{"function":"mx_state"}',1,'Explicit HKXMR001 publication and eight-frame free baseline.'),
      ('uc_v187:usize = const() {"value":4640}','uc_v187:usize = const() {"value":8192}',1,'Include the current owner record, bounded in the existing context.'),
      ('{"function":"native_disk_init_anon_ownership"}','{"function":"'+PROVIDER+'"}',1,'Call the real new ordinary provider.'),
      ('branch uc_v179 ownership(owners) no()','branch uc_v179 current_record(owners) no()',1,'Require committed phase and bind record roots to configuration.')])
    owners=replace(owners,b'block ownership(oowners:readbuf)\n',owner_record_block()+b'block ownership(oowners:readbuf)\n')
    added[-1]=owners;changes[-1]['derived_sha256']=sha(owners)
    changes[-1]['additional_block']='current_record binds phase, generation and all retained root identities.'

    clone('uc_page','mx_page',[
      ('{"value":53440}','{"value":10368}',1,'Read current frame array, not historical boot claim.')])
    clone('uc_record','mx_record',[
      ('uc_v304:u64 = const() {"value":0}','uc_v304:u64 = const() {"value":2}',1,'Initial virtual pages use current-MM owner kind two.')])
    clone('uc_publish','mx_publish',[
      ('uc_v398:u64 = const() {"value":1}','uc_v398:u64 = const() {"value":2}',1,'Explicit plan version two.'),
      ('{"function":"uc_record"}','{"function":"mx_record"}',2,'Emit explicit current owner kinds.'),
      ('{"value":3544386028025760584}','{"value":'+str(PLAN_MAGIC)+'}',1,'HKUCP002 cannot be accepted by the old physical transfer.')])
    clone('ac_config','mx_config',[
      ('{"value":3544385972359023432}','{"value":'+str(CONFIG_MAGIC)+'}',1,'Explicit configuration magic.'),
      ('ac_config__v59:u64 = const() {"value":16384}','ac_config__v59:u64 = const() {"value":10416}',1,'Expected user PD is current frame six.'),
      ('ac_config__v60:u64 = int.add.wrap(ac_config__v9,ac_config__v59)',
       'ac_config__v60:u64 = call(context,ac_config__v59,ac_config__v2) {"function":"ac_read"}',1,
       'Retain all old geometry while replacing only the user-PD ownership relation.')])
    state=clone('ac_state','mx_state',[
      ('{"value":3544386036783532872}','{"value":'+str(PUBLICATION_MAGIC)+'}',1,'Explicit current-MM publication.'),
      ('ac_state__v22:u64 = const() {"value":56}','ac_state__v22:u64 = const() {"value":48}',1,'Use immutable pristine pool capacity.'),
      ('ac_state__v24:u64 = call(claim,ac_state__v22,ac_state__v23) {"function":"ac_read"}',
       'mx_capacity:u64 = call(pool,ac_state__v22,ac_state__v23) {"function":"ac_read"}\n  mx_eight:u64 = const() {"value":8}\n  ac_state__v24:u64 = int.sub.wrap(mx_capacity,mx_eight)',1,
       'Exact current baseline is pristine free minus eight; the boot claim remains historical.'),
      ('ac_state__v35:u64 = const() {"value":1}','ac_state__v35:u64 = const() {"value":2}',1,'An exec publication advances rather than resetting the generation.'),
      ('branch ac_state__v116 history(ex) no()','branch ac_state__v116 current_history(ex) no()',1,'Recognize explicit immediate-exec history before unchanged anonymous history.')])
    state=replace(state,b'block history(hx:readbuf)\n',exec_history_blocks()+b'block history(hx:readbuf)\n')
    added[-1]=state;changes[-1]['derived_sha256']=sha(state)
    changes[-1]['additional_blocks']='current_history and exec_state require syscall59, exact exec generation, empty book and zero return/range.'

    header=('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+EXPORT+')\n'
       'import native_disk_init_anon_ownership(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n'
       'import '+PROVIDER+'(readbuf,readbuf,readbuf) -> (u64) effects(read,trap)\n').encode()
    added=[unique_block_parameters(raw) for raw in added]
    for row,raw in zip(changes,added,strict=True):
        row['derived_sha256']=sha(raw)
        row['block_parameter_alpha_rename']=True
    wire=header+legacy+unique_block_parameters(dispatch())+b''.join(added)
    inverse=old_header+replace(wire[len(header):len(header)+len(legacy)],
                              'fn mx_legacy_plan(','fn '+OLD_EXPORT+'(')
    assert inverse==original
    assert len(functions(wire))==26 and b'x86.' not in wire
    abi=dict(schema='heptakernel.disk-init-current-mm-usercopy-plan.v1',status='SOURCE_ONLY',
      export=EXPORT,profile='hepta.hia.program.disjoint.v1',
      roots=[dict(name='request',bytes=64,access='read'),dict(name='owners',bytes=65600,access='read'),
             dict(name='plan',bytes=192,access='write')],
      imports=['native_disk_init_anon_ownership',PROVIDER],
      dispatch=dict(legacy='All non-HKXMC001 configurations use the exact retained legacy entry.',
                    current='HKXMC001 version1, HKXMR001 version1, HKXMM001 phase2 only.',
                    bounded='Owner header is read only after exact 65600-byte owner extent.'),
      current_record=dict(context_offset=10240,bytes=512,pmm_view_offset=6144),
      current_publication=dict(magic='HKXMR001',version=1,minimum_generation=2,
         free_baseline='Pristine pool free minus eight, then minus live anonymous pages.',
         immediate_exec='last_kind=59, generation=exec_generation, empty anonymous book, zero result/first/pages.',
         continued='Original mmap/munmap/mprotect history, full book counts and active table validation retained.'),
      current_plan=dict(magic='HKUCP002',version=2,bytes=192,
          owner_kinds={'1':'anonymous book index','2':'current user frame index zero through five'},
          table_frame_policy='Indices six and seven are owned PD/PT frames, never user segments.',
          retained='Request grammar, ranges, guards, permissions, maximum two-page prefix, generation, and magic-last writes.'),
      original=dict(path='src/disk_init_usercopy_plan.hepta',sha256=ORIGINAL_SHA,bytes=len(original),
                    full_inverse_equal=True,retained_functions=list(fns)),
      derivations=changes,source_sha256=sha(wire),source_bytes=len(wire),functions=len(functions(wire)),
      holds=['No physical transfer implementation accepts HKUCP002 yet.',
        'No live PD/PT installation, alias retirement, CR3/TLB operation, frame retirement or syscall return.',
        'The original planner path, ABI, Make/default and qualification pins remain byte-for-byte unchanged.',
        'Pending-bootstrap owners are admitted only by the new owner provider; this planner refuses them.',
        'No complete exec qualification, repeated-exec pending mode or new native/guest execution is claimed.'])
    return wire,abi


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true')
    args=p.parse_args();raw,abi=compose();encoded=(json.dumps(abi,indent=2,sort_keys=True)+'\n').encode()
    if args.check: assert SOURCE.read_bytes()==raw and ABI.read_bytes()==encoded
    else: SOURCE.write_bytes(raw);ABI.write_bytes(encoded)
    print(json.dumps(dict(source_sha256=sha(raw),source_bytes=len(raw),functions=abi['functions'],
                          full_inverse_equal=True,mode='source-only'),sort_keys=True))


if __name__=='__main__': main()
