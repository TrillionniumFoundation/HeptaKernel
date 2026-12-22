#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a root-bound BSP lease around the complete existing activation body."""
from __future__ import annotations
import argparse,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SOURCE='src/disk_init_workspace_lease_v1.hepta'
ABI='compatibility/disk-init-workspace-lease-v1-abi.json'
ORIGINAL='src/default_task_workspace_activation.hepta'
EXPORT='native_disk_init_workspace_lease_v1'
HEADER='hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
REQUEST_MAGIC=int.from_bytes(b'HKWLQ001','little')
LEASE_MAGIC=int.from_bytes(b'HKWLS001','little')
RETIRE_MAGIC=int.from_bytes(b'HKLDR001','little')
REQUEST_BYTES=128
LEASE_BYTES=128
CEILING=0x5de000
FIELDS=dict(resident_end=16,root=24,paging_request=32,claim=40,retirement=48,
    retirement_state=56,before=64,candidate=72,lease=80,runtime=88,context=96,
    physical_base=104,physical_bytes=112,generation=120)
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def function(name,args,body,result='u64',effects='privilege,read,write,trap'):
    return f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)\nblock start({args})\n'+body+'end\n'

def read(base,offset,name):
    return f'  {name}_at:u64 = const() {{"value":{offset}}}\n  {name}:u64 = call({base},{name}_at) {{"function":"wl_read"}}\n'

def store(base,offset,value,name):
    out=f'  {name}_at:u64 = const() {{"value":{offset}}}\n'
    if isinstance(value,int):
        out+=f'  {name}_value:u64 = const() {{"value":{value}}}\n';value=name+'_value'
    return out+f'  _ = call({base},{name}_at,{value}) {{"function":"wl_write"}}\n'

def comparisons(name,args,checks,prefix=''):
    body=prefix+'  accepted:bool = const() {"value":true}\n';previous='accepted'
    for i,(base,offset,value) in enumerate(checks):
        tag='v'+str(i);body+=read(base,offset,tag)
        if isinstance(value,int):body+=f'  want{i}:u64 = const() {{"value":{value}}}\n';value='want'+str(i)
        body+=f'  equal{i}:bool = compare.eq({tag},{value})\n  all{i}:bool = bool.and({previous},equal{i})\n';previous='all'+str(i)
    return function(name,args,body+f'  ret({previous})\n','bool','privilege,read,trap')

def retained(root=ROOT):
    raw=(root/ORIGINAL).read_bytes();text=raw.decode();assert text.startswith(HEADER)
    body=text[len(HEADER):];names=re.findall(r'^fn (\w+)\(',body,re.M)
    assert len(names)==16 and names[0]=='f0' and len(set(names))==16
    mapping={n:'wl_activation' if n=='f0' else 'wl_'+n for n in names}
    pattern=r'\b('+'|'.join(map(re.escape,mapping))+r')\b'
    changed=re.sub(pattern,lambda m:mapping[m[0]],body)
    reverse={v:k for k,v in mapping.items()}
    assert re.sub(r'\b('+'|'.join(map(re.escape,reverse))+r')\b',lambda m:reverse[m[0]],changed)==body
    return raw,body,changed,mapping

MEMORY='''fn wl_read(base:u64,offset:u64) -> (u64) effects(privilege,read,trap) entry(start)
block start(base:u64,offset:u64)
  address:u64 = int.add.wrap(base,offset)
  four:u64 = const() {"value":4}
  high_address:u64 = int.add.wrap(address,four)
  low32:u32 = x86.mmio.read32(address)
  high32:u32 = x86.mmio.read32(high_address)
  low:u64 = int.cast(low32) {"mode":"wrap"}
  high:u64 = int.cast(high32) {"mode":"wrap"}
  shift:u64 = const() {"value":32}
  high_bits:u64 = int.shl.checked(high,shift)
  result:u64 = bit.or(low,high_bits)
  ret(result)
end
fn wl_write(base:u64,offset:u64,value:u64) -> () effects(privilege,write,trap) entry(start)
block start(base:u64,offset:u64,value:u64)
  address:u64 = int.add.wrap(base,offset)
  four:u64 = const() {"value":4}
  high_address:u64 = int.add.wrap(address,four)
  shift:u64 = const() {"value":32}
  high:u64 = int.shr.checked(value,shift)
  low32:u32 = int.cast(value) {"mode":"wrap"}
  high32:u32 = int.cast(high) {"mode":"wrap"}
  _ = x86.mmio.write32(address,low32)
  _ = x86.mmio.write32(high_address,high32)
  ret()
end
fn wl_extent(base:u64,size:u64,limit:u64) -> (bool) effects() entry(start)
block start(base:u64,size:u64,limit:u64)
  minimum:u64 = const() {"value":4194304}
  mask:u64 = const() {"value":7}
  zero:u64 = const() {"value":0}
  bits:u64 = bit.and(base,mask)
  aligned:bool = compare.eq(bits,zero)
  low:bool = compare.ge(base,minimum)
  end:u64 = int.add.wrap(base,size)
  no_wrap:bool = compare.ge(end,base)
  high:bool = compare.le(end,limit)
  a:bool = bool.and(aligned,low)
  b:bool = bool.and(no_wrap,high)
  valid:bool = bool.and(a,b)
  ret(valid)
end
fn wl_apart(a:u64,an:u64,b:u64,bn:u64) -> (bool) effects() entry(start)
block start(a:u64,an:u64,b:u64,bn:u64)
  ae:u64 = int.add.wrap(a,an)
  be:u64 = int.add.wrap(b,bn)
  left:bool = compare.le(ae,b)
  right:bool = compare.le(be,a)
  result:bool = bool.or(left,right)
  ret(result)
end
fn wl_fresh(lease:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(lease:u64)
  zero:u64 = const() {"value":0}
  jump loop(lease,zero)
block loop(l:u64,index:u64)
  end:u64 = const() {"value":128}
  more:bool = compare.lt(index,end)
  branch more inspect(l,index) yes()
block inspect(p:u64,at:u64)
  value:u64 = call(p,at) {"function":"wl_read"}
  zero_value:u64 = const() {"value":0}
  empty:bool = compare.eq(value,zero_value)
  eight:u64 = const() {"value":8}
  next:u64 = int.add.wrap(at,eight)
  branch empty loop(p,next) no()
block yes()
  valid:bool = const() {"value":true}
  ret(valid)
block no()
  invalid:bool = const() {"value":false}
  ret(invalid)
end
'''

def geometry():
    body=read('request',16,'limit')
    extents=[('request',None,128),('root',24,24576),('paging',32,320),('claim',40,24640),
        ('receipt',48,64),('retire_state',56,16),('before',64,24576),('candidate',72,24576),
        ('lease',80,128),('runtime',88,512),('context',96,122880)]
    body+='  admitted:bool = const() {"value":true}\n';previous='admitted'
    for name,offset,size in extents:
        if offset is not None:body+=read('request',offset,name)
        body+=f'  {name}_bytes:u64 = const() {{"value":{size}}}\n  {name}_valid:bool = call({name},{name}_bytes,limit) {{"function":"wl_extent"}}\n  {name}_all:bool = bool.and({previous},{name}_valid)\n';previous=name+'_all'
    body+='  tables_valid:bool = call(root,before,candidate,limit) {"function":"wl_wa_geometry"}\n'
    body+=f'  tables_all:bool = bool.and({previous},tables_valid)\n';previous='tables_all'
    for i,(left,_,_) in enumerate([v for v in extents if v[0] in ('before','candidate','lease')]):
        for j,(right,_,_) in enumerate(extents):
            if right==left:continue
            tag=f'apart_{i}_{j}'
            body+=f'  {tag}:bool = call({left},{left}_bytes,{right},{right}_bytes) {{"function":"wl_apart"}}\n  {tag}_all:bool = bool.and({previous},{tag})\n';previous=tag+'_all'
    return function('wl_geometry','request:u64',body+f'  ret({previous})\n','bool','privilege,read,trap')

FLOW='''fn f0(request:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)
block start(request:u64)
  flags:u64 = x86.rflags.read()
  mask:u64 = const() {"value":512}
  masked:u64 = bit.and(flags,mask)
  zero:u64 = const() {"value":0}
  quiet:bool = compare.eq(masked,zero)
  branch quiet extent(request) busy()
block extent(q:u64)
  size:u64 = const() {"value":128}
  ceiling:u64 = const() {"value":6152192}
  numeric:bool = call(q,size,ceiling) {"function":"wl_extent"}
  branch numeric geometry(q) invalid()
block geometry(gq:u64)
  geometry_ok:bool = call(gq) {"function":"wl_geometry"}
  branch geometry_ok header(gq) invalid()
block header(hq:u64)
  header_ok:bool = call(hq) {"function":"wl_request"}
  lease_at:u64 = const() {"value":80}
  lease:u64 = call(hq,lease_at) {"function":"wl_read"}
  branch header_ok fresh(hq,lease) invalid()
block fresh(fq:u64,fl:u64)
  empty:bool = call(fl) {"function":"wl_fresh"}
  branch empty claim(fq,fl) busy()
block claim(cq:u64,cl:u64)
  claim_at:u64 = const() {"value":40}
  claim_root:u64 = call(cq,claim_at) {"function":"wl_read"}
  claim_ok:bool = call(claim_root) {"function":"wl_claim"}
  branch claim_ok retirement(cq,cl) bad_claim()
block retirement(rq:u64,rl:u64)
  retired:bool = call(rq) {"function":"wl_retirement"}
  branch retired current(rq,rl) bad_retirement()
block current(iq:u64,il:u64)
  root_at:u64 = const() {"value":24}
  expected:u64 = call(iq,root_at) {"function":"wl_read"}
  actual:u64 = x86.cr3.read()
  same:bool = compare.eq(actual,expected)
  branch same transaction(iq,il) stale()
block transaction(tq:u64,tl:u64)
  result:u64 = call(tq,tl) {"function":"wl_transaction"}
  ret(result)
block invalid()
  invalid_result:u64 = const() {"value":6}
  ret(invalid_result)
block stale()
  stale_result:u64 = const() {"value":9}
  ret(stale_result)
block busy()
  busy_result:u64 = const() {"value":16}
  ret(busy_result)
block bad_claim()
  claim_result:u64 = const() {"value":21}
  ret(claim_result)
block bad_retirement()
  retirement_result:u64 = const() {"value":22}
  ret(retirement_result)
end
fn wl_snapshot(root:u64,before:u64,candidate:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(root:u64,before:u64,candidate:u64)
  zero:u64 = const() {"value":0}
  jump loop(root,before,candidate,zero)
block loop(r:u64,b:u64,c:u64,index:u64)
  words:u64 = const() {"value":3072}
  more:bool = compare.lt(index,words)
  branch more copy(r,b,c,index) done()
block copy(cr:u64,cb:u64,cc:u64,ci:u64)
  stride:u64 = const() {"value":8}
  offset:u64 = int.mul.wrap(ci,stride)
  old:u64 = call(cr,offset) {"function":"wl_read"}
  _ = call(cb,offset,old) {"function":"wl_write"}
  first:u64 = const() {"value":1568}
  last:u64 = const() {"value":1824}
  lower:bool = compare.ge(ci,first)
  upper:bool = compare.lt(ci,last)
  workspace:bool = bool.and(lower,upper)
  branch workspace mapped(cr,cb,cc,ci,offset) retained(cr,cb,cc,ci,offset,old)
block mapped(mr:u64,mb:u64,mc:u64,mi:u64,mo:u64)
  mapping:u64 = call(mi) {"function":"wl_wa_workspace_word"}
  jump retained(mr,mb,mc,mi,mo,mapping)
block retained(rr:u64,rb:u64,rc:u64,ri:u64,ro:u64,value:u64)
  _ = call(rc,ro,value) {"function":"wl_write"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ri,one)
  jump loop(rr,rb,rc,next)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
fn wl_live(root:u64,candidate:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(root:u64,candidate:u64)
  first:u64 = const() {"value":0}
  jump loop(root,candidate,first)
block loop(r:u64,c:u64,index:u64)
  words:u64 = const() {"value":3072}
  more:bool = compare.lt(index,words)
  branch more compare(r,c,index) yes()
block compare(cr:u64,cc:u64,ci:u64)
  stride:u64 = const() {"value":8}
  offset:u64 = int.mul.wrap(ci,stride)
  actual:u64 = call(cr,offset) {"function":"wl_read"}
  expected:u64 = call(cc,offset) {"function":"wl_read"}
  same:bool = call(actual,expected,ci) {"function":"wl_wa_same_current"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ci,one)
  branch same loop(cr,cc,next) no()
block yes()
  good:bool = const() {"value":true}
  ret(good)
block no()
  bad:bool = const() {"value":false}
  ret(bad)
end
fn wl_payload_zero() -> (bool) effects(privilege,read,trap) entry(start)
block start()
  first:u64 = const() {"value":0}
  jump loop(first)
block loop(offset:u64)
  bytes:u64 = const() {"value":1048576}
  more:bool = compare.lt(offset,bytes)
  branch more inspect(offset) yes()
block inspect(at:u64)
  physical:u64 = const() {"value":6422528}
  value:u64 = call(physical,at) {"function":"wl_read"}
  zero:u64 = const() {"value":0}
  empty:bool = compare.eq(value,zero)
  stride:u64 = const() {"value":8}
  next:u64 = int.add.wrap(at,stride)
  branch empty loop(next) no()
block yes()
  good:bool = const() {"value":true}
  ret(good)
block no()
  bad:bool = const() {"value":false}
  ret(bad)
end
'''

def request_check():
    prefix=read('request',16,'end')+read('request',24,'root')+read('request',32,'paging')
    return comparisons('wl_request','request:u64',[
        ('request',0,REQUEST_MAGIC),('request',8,1),('request',104,0x620000),
        ('request',112,1048576),('request',120,1),('paging',0,3),
        ('paging',8,0x100000),('paging',16,'end'),('paging',24,'root')],prefix)

def claim_check():
    expected=[3,1,1,0,1048576,0x620000,1048576,1]
    return comparisons('wl_claim','claim:u64',[('claim',i*8,v) for i,v in enumerate(expected)])

def retirement_check():
    prefix=read('request',24,'root')+read('request',48,'receipt')+read('request',56,'state')
    expected=[RETIRE_MAGIC,1,'root',0x610000,5,'root','root',0]
    return comparisons('wl_retirement','request:u64',
        [('receipt',i*8,v) for i,v in enumerate(expected)]+[('state',0,1),('state',8,0)],prefix)

def transaction():
    body=''
    for key in ('root','before','candidate','resident_end','claim','retirement'):
        body+=read('request',FIELDS[key],key)
    body+=store('lease',16,1,'preparing')
    for i,value in enumerate([LEASE_MAGIC,1,1,1,'root','request','claim','retirement',
            'before','candidate','resident_end',0,0,0,1,0]):
        if i!=2:body+=store('lease',i*8,value,'header'+str(i))
    body+='  copied:u64 = call(root,before,candidate) {"function":"wl_snapshot"}\n'
    body+=store('lease',16,2,'installing')
    body+='  activated:u64 = call(root,before,candidate,resident_end) {"function":"wl_activation"}\n'
    body+=store('lease',88,'activated','activation_status')
    body+='''  zero:u64 = const() {"value":0}
  success:bool = compare.eq(activated,zero)
  branch success post(request,lease,root,candidate) failure(lease,activated)
block failure(l:u64,status:u64)
  poison:u64 = const() {"value":13}
  uncertain:bool = compare.eq(status,poison)
  failed:u64 = const() {"value":4}
  poisoned:u64 = const() {"value":5}
  phase:u64 = select(uncertain,poisoned,failed)
  phase_at:u64 = const() {"value":16}
  _ = call(l,phase_at,phase) {"function":"wl_write"}
  ret(status)
block post(q:u64,l2:u64,r:u64,c:u64)
  observed:u64 = x86.cr3.read()
  same_root:bool = compare.eq(observed,r)
  complete:bool = call(r,c) {"function":"wl_live"}
  both:bool = bool.and(same_root,complete)
  branch both zero_check(q,l2,r,c) bad_post(l2)
block zero_check(q2:u64,l3:u64,r2:u64,c2:u64)
  zeroed:bool = call() {"function":"wl_payload_zero"}
  branch zeroed final_check(q2,l3,r2,c2) bad_zero(l3)
block final_check(q3:u64,l4:u64,r3:u64,c3:u64)
  final_root:u64 = x86.cr3.read()
  root_stable:bool = compare.eq(final_root,r3)
  final_tables:bool = call(r3,c3) {"function":"wl_live"}
  stable:bool = bool.and(root_stable,final_tables)
  branch stable publish(l4,r3) bad_post(l4)
block publish(pl:u64,pr:u64)
'''
    body+=store('pl',96,'pr','post_root')+store('pl',104,1048576,'observed_zero_bytes')
    body+=store('pl',16,3,'publish_active')
    body+='''  ok:u64 = const() {"value":0}
  ret(ok)
block bad_post(bp:u64)
  bad_post_status:u64 = const() {"value":24}
  jump poisoned(bp,bad_post_status)
block bad_zero(bz:u64)
  bad_zero_status:u64 = const() {"value":23}
  jump poisoned(bz,bad_zero_status)
block poisoned(bl:u64,error:u64)
'''
    body+=store('bl',120,'error','post_failure')+store('bl',16,5,'poisoned_phase')
    body+='  ret(error)\n'
    return function('wl_transaction','request:u64,lease:u64',body,effects='privilege,atomic,read,write,trap')

def source(root=ROOT):
    return (HEADER+FLOW+MEMORY+geometry()+request_check()+claim_check()+
        retirement_check()+transaction()+retained(root)[2]).encode()

def contract(root=ROOT):
    original,body,changed,mapping=retained(root)
    return dict(schema='heptakernel.disk-init-workspace-lease-abi.v1',status='SPECIFICATION_ONLY',
        source=SOURCE,source_sha256=sha(source(root)),profile='hepta.hia.program.kernel-tlb.v1',
        export=EXPORT,parameters=['request:u64'],result='u64',request_bytes=128,lease_bytes=128,
        request_fields=FIELDS,request_magic=REQUEST_MAGIC,lease_magic=LEASE_MAGIC,
        phases=dict(FRESH=0,PREPARED=1,INSTALLING=2,ACTIVE=3,FAILED=4,POISONED=5),
        lease_words=['magic','version','phase','generation','root','request','claim','retirement',
            'before','candidate','resident_end','activation_status','observed_root',
            'physical_zero_bytes','attempts','postcondition_status'],
        original_claim_header=[3,1,1,0,1048576,0x620000,1048576,1],
        original_retirement_magic=RETIRE_MAGIC,resident_ceiling=CEILING,
        table_bytes=24576,table_alignment=4096,workspace=[0x620000,0x720000],
        guards=[[0x61f000,0x620000],[0x720000,0x721000]],
        retained_activation=dict(path=ORIGINAL,bytes=len(original),sha256=sha(original),
            body_sha256=sha(body.encode()),private_body_sha256=sha(changed.encode()),renames=mapping,
            complete_original_functions=16,original_file_unchanged=True),
        preflight_refusals=dict(invalid=6,wrong_current_root=9,IF_or_existing_lease=16,
            invalid_claim=21,incomplete_retirement=22),
        post_install_refusals=dict(nonzero_payload=23,root_or_table_mismatch=24),
        activation_returns_preserved=True,activation_status13_poisoned=True,
        successful_mapping_reread_words=6144,successful_zero_read_bytes=1048576,
        root_bound_bootstrap_lease=True,transferable_task_lease=False,
        caller_requirements=[
            'The exact linker-bound request and every named extent are owned resident allocations.',
            'The genuine physical claim and original legacy loader-retire run once before this call.',
            'One exclusive BSP phase with IF=0 excludes NMI/reentry/SMP/DMA mutation and all consumers.',
            'Current legacy HKUSR001 identity is preserved; no HKDDOM01 record is synthesized.',
            'Request and original ownership roots stay immutable; new mutable roots exclude all original roots and stacks.',
            'An ACTIVE phase is published only after native activation, two whole-table readbacks and full physical zero readback.',
            'A non-ACTIVE phase cannot authorize access; FAILED or POISONED cannot be reset or retried.',
            'The isolated boot stops before anonymous initialization or user consumers that reject the additional mappings.'],
        multiword_atomic_publication=False,physical_release=False,SMP=False,default_runtime_connected=False,
        full_linux_acceptance='HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');a=p.parse_args()
    data=source();abi=(json.dumps(contract(),sort_keys=True,indent=2)+'\n').encode()
    for name,payload in ((SOURCE,data),(ABI,abi)):
        path=ROOT/name
        if a.check:assert path.read_bytes()==payload,name
        else:path.write_bytes(payload)
    print(json.dumps(dict(source_sha256=sha(data),source_bytes=len(data),functions=len(re.findall(rb'^fn ',data,re.M)),status='SOURCE_CHECKED' if a.check else 'AUTHORED')))

if __name__=='__main__':main()
