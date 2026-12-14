#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary private exec FD plans on fully allocated, disjoint host buffers.

This observes complete terminal bytes, not mapping commits, user copies,
intermediate publication order, privileged exec, or a live process replacement.
"""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec FD plan host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_fd_plan_build_support as native
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
SIZES=(48,9024,18384)
GUARD=64
READY=0x3144465845414948
PIN=0x3130304558454b48
SCHEMA='heptakernel.disk-init-exec-fd-plan-host.v1'

def word(raw,at):
    return int.from_bytes(raw[at:at+8],'little')

def put(raw,at,value):
    raw[at:at+8]=(value&MASK).to_bytes(8,'little')

def inode_at(inode):
    assert inode in (1,2)
    return 768+(inode-1)*4112

def fields(raw,at,count):
    return [word(raw,at+8*i) for i in range(count)]

def decode_graph(raw):
    """Independent finite table model; no production HIA predicate is evaluated."""
    fds=[fields(raw,32*i,4)+fields(raw,256+16*i,2) for i in range(8)]
    ofds=[fields(raw,384+48*i,6) for i in range(8)]
    return fds,ofds

def canonical(raw):
    fds,ofds=decode_graph(raw)
    refs=[0]*8
    for generation,obj,mode,reserved,tag,flags in fds:
        if obj>8 or mode>3 or reserved or tag!=generation or flags>1:return False
        if (obj==0)!=(mode==0):return False
        if not obj:
            if flags:return False
        else:
            target=ofds[obj-1]
            if target[1]==0 or target[3]!=mode or target[5]==0:return False
            refs[obj-1]+=1
    for i,(generation,inode,cursor,access,append,count) in enumerate(ofds):
        if count!=refs[i]:return False
        if not inode:
            if cursor or access or append or count:return False
        elif not (generation>0 and inode<=2 and cursor<(1<<63)
                  and 1<=access<=3 and append in (0,1024) and count>0):return False
    if word(raw,776)>4096 or word(raw,4888)>4096:return False
    magic,epoch,active,active_epoch=fields(raw,8992,4)
    if magic!=PIN or epoch==0 or active>2:return False
    return active_epoch==(word(raw,inode_at(active)) if active else 0)

def chosen(raw):
    fds,_=decode_graph(raw)
    return [(i,row[1],row[0]+1) for i,row in enumerate(fds) if row[2] and row[5]==1]

def preflight(request,live):
    version,number,epoch,inode,inode_epoch,reserved=fields(request,0,6)
    if version!=1 or reserved or inode not in (1,2):return -22
    if number!=59:return -38
    if not canonical(live):return -5
    if epoch!=word(live,9000) or inode_epoch!=word(live,inode_at(inode)):return -11
    fds,ofds=decode_graph(live)
    if any(row[1]==inode and row[3]&2 for row in ofds):return -26
    selected=chosen(live)
    if epoch==MASK or any(fds[fd][0]==MASK for fd,_,_ in selected):return -75
    if any(ofds[obj-1][0]==MASK for obj in {obj for _,obj,_ in selected}):return -75
    return 0

def private_fd_effects(live):
    """Construct descriptor closes and ordered records with Python tuple arithmetic."""
    stage=bytearray(live)
    releases=chosen(live)
    reply=bytearray(216);put(reply,16,len(releases))
    for index,(fd,obj,generation) in enumerate(releases):
        for offset,value in ((32*fd,generation),(32*fd+8,0),(32*fd+16,0),
                             (256+16*fd,generation),(264+16*fd,0)):
            put(stage,offset,value)
        for offset,value in enumerate((fd,obj,generation)):put(reply,24+24*index+8*offset,value)
    return stage,reply

def aggregate_ofds(live,stage):
    releases=chosen(live);_,ofds=decode_graph(live)
    counts=[sum(obj==i+1 for _,obj,_ in releases) for i in range(8)]
    for i,(row,count) in enumerate(zip(ofds,counts,strict=True)):
        if not count:continue
        generation,inode,cursor,access,append,refs=row
        remaining=refs-count
        changed=[generation+1,inode,cursor,access,append,remaining]
        if not remaining:changed[1:5]=[0,0,0,0]
        for field,value in enumerate(changed):put(stage,384+48*i+8*field,value)

def transaction_bytes(request,live,fixture=None):
    """Expected private terminal effects, including independent provider status/errno."""
    transaction=bytearray(18384)
    transaction[64:112]=request[:48]
    transaction[112:9136]=live[:9024]
    stage,reply=private_fd_effects(live[:9024])
    put(transaction,18160,1)
    fixture={} if fixture is None else fixture
    status=fixture.get('status',0)
    error=fixture.get('errno',0)&MASK
    if 'errno' in fixture:put(reply,8,error)
    if 'reply_status' in fixture:put(reply,0,fixture['reply_status'])
    if 'extra_count' in fixture:put(reply,16,len(chosen(live))+fixture['extra_count'])
    if 'tail' in fixture:put(reply,208,fixture['tail'])
    if status:
        result=-5
    elif error:
        result=-75 if error==((-75)&MASK) else -5
    else:
        aggregate_ofds(live,stage)
        valid_stage,valid_reply=private_fd_effects(live)
        aggregate_ofds(live,valid_stage)
        if stage!=valid_stage or reply!=valid_reply:result=-5
        else:
            result=0
            header=(READY,1,48,9024,18384,len(chosen(live)),word(live,9000)+1,0)
            for index,value in enumerate(header):put(transaction,index*8,value)
    transaction[9136:18160]=stage
    transaction[18168:18384]=reply
    return result,bytes(transaction)

def prediction(entry,before,lengths,fixture=None):
    assert entry in ('prepare','validate') and len(before)==len(lengths)==3
    assert all(len(raw)>=size and 0<=length<=len(raw)
        for raw,size,length in zip(before,SIZES,lengths,strict=True))
    if tuple(lengths)!=SIZES:return (-22)&MASK,list(map(bytes,before))
    request,live,transaction=before
    if entry=='prepare':
        error=preflight(request,live)
        if error:return error&MASK,list(map(bytes,before))
        result,planned=transaction_bytes(request,live,fixture)
        return result&MASK,[bytes(request),bytes(live),planned+transaction[18384:]]
    header=fields(transaction,0,8)
    if header[:5]!=[READY,1,48,9024,18384] or header[7]!=0:
        return (-22)&MASK,list(map(bytes,before))
    if transaction[64:112]!=request[:48] or transaction[112:9136]!=live[:9024]:
        return (-11)&MASK,list(map(bytes,before))
    error=preflight(request,live)
    if error:return error&MASK,list(map(bytes,before))
    result,planned=transaction_bytes(request,live)
    assert result==0
    return (0 if transaction[:18384]==planned else (-5)&MASK),list(map(bytes,before))

def state(seed,pattern,mask,*,epoch=1,candidate_epochs=(11,29),active=0):
    raw=bytearray(hashlib.shake_256(seed+b'canonical').digest(9024))
    raw[:768]=bytes(768)
    generations=(0,1,0xffffffff,0x100000000,1<<63,MASK-2,13,MASK-1)
    counts=[pattern.count(i+1) for i in range(8)]
    for i,obj in enumerate(pattern):
        generation=generations[i]
        for at,value in ((32*i,generation),(32*i+8,obj),(32*i+16,1 if obj else 0),
                         (32*i+24,0),(256+16*i,generation),(264+16*i,(mask>>i)&1 if obj else 0)):
            put(raw,at,value)
    for i,count in enumerate(counts):
        values=[(i+1)*17,1+i%2,(i*137)&((1<<63)-1),1,1024 if i%2 else 0,count] if count else [i*9,0,0,0,0,0]
        if count and i==7:values[0]=MASK-1
        for field,value in enumerate(values):put(raw,384+48*i+8*field,value)
    for inode,epoch_value in enumerate(candidate_epochs,1):
        put(raw,inode_at(inode),epoch_value);put(raw,inode_at(inode)+8,4096 if inode==1 else 217)
    for index,value in enumerate((PIN,epoch,active,candidate_epochs[active-1] if active else 0)):
        put(raw,8992+8*index,value)
    assert canonical(raw)
    return bytes(raw)

def request(live,*,candidate=1):
    return struct.pack('<6Q',1,59,word(live,9000),candidate,word(live,inode_at(candidate)),0)

def seeded_transaction(seed,name):
    return hashlib.shake_256(seed+name.encode()+b'transaction').digest(18384)

def mutate_word(raw,at,value):
    changed=bytearray(raw);put(changed,at,value);return bytes(changed)

def with_access(raw,obj,access):
    changed=bytearray(raw);put(changed,384+(obj-1)*48+24,access)
    for fd in range(8):
        if word(raw,fd*32+8)==obj:put(changed,fd*32+16,access)
    assert canonical(changed)
    return bytes(changed)

def planned_cases(seed):
    """Bounded independent workload inventory; no native code or faults are used here."""
    rows=[]
    def add(name,entry,before,category,*,lengths=SIZES,reuse_of=None,fixture=None):
        assert len(before)==3
        allocated=[raw+hashlib.shake_256(seed+name.encode()+str(i).encode()).digest(max(0,length-len(raw)))
                   for i,(raw,length) in enumerate(zip(before,lengths,strict=True))]
        rows.append(dict(name=name,entry=entry,before=allocated,lengths=tuple(lengths),
            category=category,reuse_of=reuse_of,fixture=fixture))
    patterns=((1,2,3,4,5,6,7,8),(1,1,1,1,1,1,1,1),
              (1,1,2,2,3,3,4,4),(1,0,2,1,0,2,8,8))
    epochs=(1,0xffffffff,0x100000000,MASK-1)
    for pi,pattern in enumerate(patterns):
        for mask in range(256):
            name=f'matrix-{pi}-{mask}'
            live=state(seed,pattern,mask,epoch=epochs[mask%4],active=mask%3)
            q=request(live,candidate=1+(mask%2))
            before=[q,live,seeded_transaction(seed,name)]
            code,after=prediction('prepare',before,SIZES);assert code==0
            add(name,'prepare',before,'cloexec-alias-matrix')
            add(name+'-validate','validate',after,'fresh-plan',reuse_of=name)
            if mask in (0,255):
                add(name+'-repeat','prepare',after,'repeat-plan',reuse_of=name+'-validate')
                bad=mutate_word(q,0,2)
                add(name+'-refused-ready','prepare',[bad,live,after[2]],'refused-existing-ready',
                    reuse_of=name+'-repeat')
    base_live=state(seed,patterns[0],0x55)
    q=request(base_live);scratch=seeded_transaction(seed,'baseline')
    code,ready=prediction('prepare',[q,base_live,scratch],SIZES);assert code==0
    for index,size in enumerate(SIZES):
        for bad in (0,1,size-1,size+1,size+8):
            lengths=list(SIZES);lengths[index]=bad
            for entry,roots in (('prepare',[q,base_live,scratch]),('validate',ready)):
                add(f'shape-{entry}-{index}-{bad}',entry,roots,'shape',lengths=lengths)
    for lengths in ((0,0,0),(47,9023,18383),(49,9025,18385),(0,9024,0)):
        for entry,roots in (('prepare',[q,base_live,scratch]),('validate',ready)):
            add(f'shape-{entry}-combined-'+str(len(rows)),entry,roots,'shape',lengths=lengths)
    bad_request={0:(0,2,MASK),8:(0,58,60,(1<<32)+59,(1<<63)+59,MASK),
                 16:(0,2,(1<<32)+1,MASK),24:(0,3,(1<<32)+1,MASK),
                 32:(0,12,(1<<32)+11,MASK),40:(1,1<<32,MASK)}
    for offset,values in bad_request.items():
        for value in values:
            add(f'request-{offset}-{value}','prepare',
                [mutate_word(q,offset,value),base_live,scratch],'request-admission')
    for index in range(8):
        fd=32*index
        for offset,value in ((8,9),(16,4),(24,1)):
            add(f'bad-fd-{index}-{offset}','prepare',[q,mutate_word(base_live,fd+offset,value),scratch],'invalid-canonical')
        for offset,value in ((256+16*index,word(base_live,fd)^1),(264+16*index,2)):
            add(f'bad-sidecar-{index}-{offset}','prepare',[q,mutate_word(base_live,offset,value),scratch],'invalid-canonical')
        for offset,value in ((0,0),(8,3),(16,1<<63),(24,0),(32,1),(40,9)):
            add(f'bad-ofd-{index}-{offset}','prepare',
                [q,mutate_word(base_live,384+48*index+offset,value),scratch],'invalid-canonical')
    for offset,value in ((776,4097),(4888,MASK),(8992,0),(9000,0),(9008,3),(9016,1)):
        add(f'bad-pin-inode-{offset}','prepare',[q,mutate_word(base_live,offset,value),scratch],'invalid-canonical')
    empty=state(seed,(0,)*8,0)
    for offset,value in ((264,1),(256,word(empty,0)^1),(400,1),(416,1024),(424,1)):
        add(f'bad-vacant-{offset}','prepare',[request(empty),mutate_word(empty,offset,value),scratch],'invalid-canonical')
    # Every errno stage is tested in precedence with a later invalid condition.
    bad_graph=mutate_word(base_live,24,1)
    for label,badq in (('request-before-number',mutate_word(mutate_word(q,0,2),8,1<<32)),
                      ('number-before-graph',mutate_word(q,8,(1<<32)+59))):
        add(label,'prepare',[badq,bad_graph,scratch],'refusal-precedence')
    writer=with_access(base_live,1,3)
    add('epoch-before-writer','prepare',[mutate_word(request(writer),16,2),writer,scratch],'refusal-precedence')
    writer_max=mutate_word(writer,9000,MASK)
    add('writer-before-headroom','prepare',[request(writer_max),writer_max,scratch],'refusal-precedence')
    for access in (2,3):
        for mask in (0,1,255):
            live=with_access(state(seed,patterns[1],mask),1,access)
            add(f'writer-{access}-{mask}','prepare',[request(live),live,scratch],'original-writer-before-cloexec')
            add(f'other-inode-writer-{access}-{mask}','prepare',[request(live,candidate=2),live,scratch],'other-inode-writer')
    for selected in (False,True):
        live=state(seed,patterns[0],1 if selected else 0)
        for kind,at in (('fd',0),('ofd',384)):
            changed=bytearray(live);put(changed,at,MASK)
            if kind=='fd':put(changed,256,MASK)
            add(f'headroom-{kind}-{selected}','prepare',[request(changed),bytes(changed),scratch],'affected-generation-headroom')
    for epoch in (MASK-1,MASK):
        live=state(seed,patterns[0],255,epoch=epoch)
        add(f'exec-headroom-{epoch}','prepare',[request(live),live,scratch],'exec-generation-headroom')
    for bit in range(64):
        epoch=1<<bit
        live=state(seed,patterns[2],0x33,candidate_epochs=(epoch,MASK^epoch),active=1)
        q1=request(live);before=[q1,live,scratch]
        add(f'inode-epoch-{bit}','prepare',before,'full-u64-inode-epochs')
        result,after=prediction('prepare',before,SIZES);assert result==0
        add(f'inode-epoch-{bit}-validate','validate',after,'full-u64-inode-epochs',reuse_of=f'inode-epoch-{bit}')
    for active in (0,1,2):
        live=state(seed,patterns[2],0x33,candidate_epochs=(0,MASK),active=active)
        add(f'inode-epoch-zero-max-{active}','prepare',[request(live),live,scratch],'full-u64-inode-epochs')
    # Readonly freshness detects raw byte changes, not only epochs or metadata.
    for offset in (0,7,8,255,256,383,384,767,768,775,776,783,784,4879,4880,4895,8991,8992,9000,9008,9016,9023):
        live=bytearray(base_live);live[offset]^=0x80
        add(f'stale-live-{offset}','validate',[q,bytes(live),ready[2]],'whole-live-freshness')
    for offset in range(48):
        changed=bytearray(q);changed[offset]^=0x80
        add(f'stale-request-{offset}','validate',[bytes(changed),base_live,ready[2]],'whole-request-freshness')
    mutation_offsets=sorted(set(list(range(0,112,8))+list(range(9136,9136+768,8))+
        list(range(18160,18384,8))+[112,119,367,368,495,496,879,880,9135]+
        [9136+x for x in (768,775,776,783,784,4879,4880,4895,8991,8992,9000,9008,9016,9023)]))
    for offset in mutation_offsets:
        changed=bytearray(ready[2]);changed[offset]^=0x40
        add(f'bad-private-plan-{offset}','validate',[q,base_live,bytes(changed)],'complete-plan-validation')
    assert len(rows)==len({row['name'] for row in rows})==2609
    return rows

def control_witness(seed,label,kind):
    pattern=(1,1,2,2,3,3,4,4)
    live=state(seed,pattern,0x57);q=request(live);scratch=seeded_transaction(seed,label)
    lengths=SIZES;entry='prepare'
    if kind=='bad-request-shape':
        lengths=(49,9024,18384);q+=b'\xa7'
    elif kind=='high-number':q=mutate_word(q,8,(1<<32)+59)
    elif kind=='bad-canonical':live=mutate_word(live,776,4097)
    elif kind=='bad-pin':live=mutate_word(live,8992,0)
    elif kind=='stale-epoch':q=mutate_word(q,16,2)
    elif kind=='writer':live=with_access(live,1,3);q=request(live)
    elif kind=='exec-max':live=mutate_word(live,9000,MASK);q=request(live)
    elif kind=='ofd-max':live=mutate_word(live,384,MASK)
    elif kind.startswith('validate-'):
        entry='validate';result,scratch=transaction_bytes(q,live);assert result==0
        if kind=='validate-long':
            lengths=(48,9024,18385);scratch+=b'\x8b'
        elif kind=='validate-tail':scratch=mutate_word(scratch,18376,1)
        elif kind=='validate-stage':scratch=mutate_word(scratch,9136+384+16,999)
        elif kind=='validate-stale':
            changed=bytearray(live);changed[1000]^=1;live=bytes(changed)
        else:raise AssertionError(kind)
    else:assert kind=='valid'
    return dict(name=label,entry=entry,before=[q,live,scratch],lengths=lengths,
                category='source-control',reuse_of=None,fixture=None)

CONTROL_ROWS = [
  {
    "name": "accept-wrong-request-shape",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v2:usize = const() {\"value\":48}",
    "new": "v2:usize = const() {\"value\":49}",
    "witness": "bad-request-shape"
  },
  {
    "name": "wrong-shape-result",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v87:u64 = const() {\"value\":18446744073709551594}",
    "new": "v87:u64 = const() {\"value\":0}",
    "witness": "bad-request-shape"
  },
  {
    "name": "accept-wrong-readonly-extent",
    "function": "native_disk_init_exec_fd_plan_validate",
    "old": "v9:usize = const() {\"value\":18384}",
    "new": "v9:usize = const() {\"value\":18385}",
    "witness": "validate-long"
  },
  {
    "name": "accept-high-syscall-alias",
    "function": "xp_preflight",
    "old": "v20:u64 = const() {\"value\":59}",
    "new": "v20:u64 = const() {\"value\":4294967355}",
    "witness": "high-number"
  },
  {
    "name": "omit-canonical-admission",
    "function": "xp_preflight",
    "old": "v24:bool = bool.and(v22,v23)",
    "new": "v24:bool = const() {\"value\":true}",
    "witness": "bad-canonical"
  },
  {
    "name": "accept-invalid-pin",
    "function": "xp_preflight",
    "old": "v24:bool = bool.and(v22,v23)",
    "new": "v24:bool = bool.or(v22,v23)",
    "witness": "bad-pin"
  },
  {
    "name": "ignore-one-requested-epoch",
    "function": "xp_preflight",
    "old": "v35:bool = bool.and(v33,v34)",
    "new": "v35:bool = bool.or(v33,v34)",
    "witness": "stale-epoch"
  },
  {
    "name": "ignore-original-writer",
    "function": "xp_preflight",
    "old": "v36:bool = call(writers_live,writers_inode) {\"function\":\"xp_eio_writable\"}",
    "new": "v36:bool = const() {\"value\":false}",
    "witness": "writer"
  },
  {
    "name": "accept-exhausted-exec-generation",
    "function": "xp_preflight",
    "old": "v39:bool = compare.lt(headroom_epoch,v38)",
    "new": "v39:bool = compare.le(headroom_epoch,v38)",
    "witness": "exec-max"
  },
  {
    "name": "ignore-affected-ofd-headroom",
    "function": "xp_preflight",
    "old": "v37:bool = call(headroom_live) {\"function\":\"xp_headroom\"}",
    "new": "v37:bool = const() {\"value\":true}",
    "witness": "ofd-max"
  },
  {
    "name": "increment-ofd-generation-twice",
    "function": "xp_expected_ofd_word",
    "old": "v18:u64 = const() {\"value\":1}",
    "new": "v18:u64 = const() {\"value\":2}",
    "witness": "valid"
  },
  {
    "name": "increase-instead-of-release-refs",
    "function": "xp_expected_ofd_word",
    "old": "v8:u64 = int.sub.wrap(v5,v2)",
    "new": "v8:u64 = int.add.wrap(v5,v2)",
    "witness": "valid"
  },
  {
    "name": "clear-continuing-ofd-fields",
    "function": "xp_expected_ofd_word",
    "old": "v12:u64 = select(v10,v11,v7)",
    "new": "v12:u64 = select(v10,v11,v11)",
    "witness": "valid"
  },
  {
    "name": "skip-private-ofd-stage",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v43:u32 = call(stage_live,stage_transaction) {\"function\":\"xp_stage_ofds\"}",
    "new": "v43:u32 = const() {\"value\":0}",
    "witness": "valid"
  },
  {
    "name": "publish-only-one-ofd-count",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v50:u64 = const() {\"value\":0}",
    "new": "v50:u64 = const() {\"value\":1}",
    "witness": "valid"
  },
  {
    "name": "wrong-ready-word",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v75:u64 = const() {\"value\":3550039751207766344}",
    "new": "v75:u64 = const() {\"value\":3550039751207766345}",
    "witness": "valid"
  },
  {
    "name": "retain-private-scratch-tail",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v15:u32 = call(initialize_transaction) {\"function\":\"xp_zero\"}",
    "new": "v15:u32 = const() {\"value\":0}",
    "witness": "valid"
  },
  {
    "name": "omit-request-snapshot",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v17:u32 = call(initialize_request,initialize_transaction,v16) {\"function\":\"xp_copy\"}",
    "new": "v17:u32 = const() {\"value\":0}",
    "witness": "valid"
  },
  {
    "name": "omit-live-snapshot",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v19:u32 = call(initialize_live,initialize_transaction,v18) {\"function\":\"xp_copy\"}",
    "new": "v19:u32 = const() {\"value\":0}",
    "witness": "valid"
  },
  {
    "name": "omit-staged-clone",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v21:u32 = call(initialize_live,initialize_transaction,v20) {\"function\":\"xp_copy\"}",
    "new": "v21:u32 = const() {\"value\":0}",
    "witness": "valid"
  },
  {
    "name": "check-only-metadata-freshness",
    "function": "native_disk_init_exec_fd_plan_validate",
    "old": "v19:u64 = const() {\"value\":9024}",
    "new": "v19:u64 = const() {\"value\":768}",
    "witness": "validate-stale"
  },
  {
    "name": "ignore-release-packet",
    "function": "native_disk_init_exec_fd_plan_validate",
    "old": "v38:bool = call(releases_live,releases_transaction) {\"function\":\"xp_verify_releases\"}",
    "new": "v38:bool = const() {\"value\":true}",
    "witness": "validate-tail"
  },
  {
    "name": "ignore-private-canonical-stage",
    "function": "native_disk_init_exec_fd_plan_validate",
    "old": "v37:bool = call(staged_live,staged_transaction) {\"function\":\"xp_verify_staged\"}",
    "new": "v37:bool = const() {\"value\":true}",
    "witness": "validate-stage"
  },
  {
    "name": "wrong-freshness-errno",
    "function": "native_disk_init_exec_fd_plan_validate",
    "old": "v40:u64 = const() {\"value\":18446744073709551605}",
    "new": "v40:u64 = const() {\"value\":18446744073709551611}",
    "witness": "validate-stale"
  },
  {
    "name": "wrong-prepare-result",
    "function": "native_disk_init_exec_fd_plan",
    "old": "v78:u64 = const() {\"value\":0}",
    "new": "v78:u64 = const() {\"value\":1}",
    "witness": "valid"
  },
  {
    "name": "invert-cloexec-selection",
    "function": "xp_selected",
    "old": "v14:bool = compare.eq(v10,v13)",
    "new": "v14:bool = compare.ne(v10,v13)",
    "witness": "valid"
  }
]

PROVIDER_FIXTURES=(
    ('status-one',{'status':1}),('status-high-bit',{'status':0x80000000}),
    ('status-all-bits',{'status':0xffffffff}),
    ('errno-overflow',{'errno':(-75)&MASK}),('errno-io',{'errno':(-5)&MASK}),
    ('errno-low32-alias',{'errno':0x12345678ffffffb5}),
    ('reply-status-one',{'reply_status':1}),('reply-status-high32',{'reply_status':1<<32}),
    ('reply-count',{'extra_count':1}),('reply-unused-tail',{'tail':0x8877665544332211}))

def changed_source(source,control):
    found=re.search(rb'^fn '+re.escape(control['function'].encode())+rb'\(',source,re.M)
    assert found is not None,control['name']
    end=source.index(b'\nend\n',found.start())+5;body=source[found.start():end]
    old,new=control['old'].encode(),control['new'].encode()
    assert old!=new and body.count(old)==1,control['name']
    return source[:found.start()]+body.replace(old,new,1)+source[end:]

def provider_fixture_source(fixture):
    """Change only ordinary write_header effects; every store remains in its valid reply."""
    assert len(fixture)==1
    source=native.provider_source()
    start=source.index(b'fn write_header(');end=source.index(b'\nend\n',start)+5
    body=source[start:end]
    if 'status' in fixture:
        old=b'  ret(status)\n'
        new=('  fixture_status:u32 = const() {"value":'+str(fixture['status'])+'}\n  ret(fixture_status)\n').encode()
    elif 'errno' in fixture:
        old=b'  w1:u32 = call(reply,o8,error) {"function":"write_u64"}'
        new=('  fixture_errno:u64 = const() {"value":'+str(fixture['errno'])+'}\n'
             '  w1:u32 = call(reply,o8,fixture_errno) {"function":"write_u64"}').encode()
    elif 'reply_status' in fixture:
        old=b'  code:u64 = int.cast(status) {"mode":"wrap"}'
        new=('  code:u64 = const() {"value":'+str(fixture['reply_status'])+'}').encode()
    elif 'extra_count' in fixture:
        old=b'  w2:u32 = call(reply,o16,count) {"function":"write_u64"}'
        new=('  fixture_one:u64 = const() {"value":1}\n'
             '  fixture_count:u64 = int.add.wrap(count,fixture_one)\n'
             '  w2:u32 = call(reply,o16,fixture_count) {"function":"write_u64"}').encode()
    else:
        assert 'tail' in fixture
        old=b'  ret(status)\n'
        new=('  fixture_at:usize = const() {"value":208}\n'
             '  fixture_value:u64 = const() {"value":'+str(fixture['tail'])+'}\n'
             '  fixture_written:u32 = call(reply,fixture_at,fixture_value) {"function":"write_u64"}\n'
             '  ret(status)\n').encode()
    assert body.count(old)==1
    return source[:start]+body.replace(old,new,1)+source[end:]

class Root:
    def __init__(self,raw):
        guarded=self.guarded(raw);self.owner=C.create_string_buffer(guarded,len(guarded))
        self.pointer=C.addressof(self.owner)+GUARD
    @staticmethod
    def guarded(raw):
        return b'\x69'*GUARD+bytes(raw)+b'\xb7'*GUARD
    def read(self):
        raw=self.owner.raw
        assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
        return raw[GUARD:-GUARD]
    def reset(self,raw):
        assert len(raw)+2*GUARD==len(self.owner)
        self.owner.raw=self.guarded(raw)

def load_library(path):
    path=Path(path);raw=path.read_bytes();parsed=elf(raw);section=parsed['sections']['.text']
    library=C.CDLL(str(path));exports={}
    for key,name in (('prepare',native.EXPORT),('validate',native.VALIDATE)):
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
        exports[key]=function
    base=C.cast(exports['prepare'],C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    assert C.cast(exports['validate'],C.c_void_p).value==base+parsed['symbols'][native.VALIDATE]['value']
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,exports,reread

def source_paths():
    paths={Path(__file__).resolve(),ROOT/'docs/native-disk-init-exec-fd-plan-host.md',*native.source_paths()}
    return sorted(paths)

def campaign(seed):
    rows=planned_cases(seed)
    for control in CONTROL_ROWS:
        case=control_witness(seed,'witness/'+control['name'],control['witness'])
        case.update(kind='original-witness',control=control['name'])
        rows.append(case)
        changed=dict(case,name='control/'+control['name'],kind='compiled-control')
        rows.append(changed)
    for name,fixture in PROVIDER_FIXTURES:
        case=control_witness(seed,'provider/'+name,'valid')
        case.update(kind='controlled-provider',fixture=fixture,control=name)
        rows.append(case)
    for row in rows:row.setdefault('kind','original')
    assert len(rows)==len({row['name'] for row in rows})==2671
    return rows

def inventory(seed):
    return [dict(name=row['name'],entry=row['entry'],kind=row['kind'],category=row['category'],
        lengths=list(row['lengths']),allocation_bytes=list(map(len,row['before'])),
        before_sha256=list(map(sha,row['before'])),reuse_of=row['reuse_of'],
        fixture=row['fixture'],control=row.get('control'),
        expected_difference=row['kind']=='compiled-control') for row in campaign(seed)]

def verify_saved(output):
    """Recompute complete terminal roots without invoking either native export."""
    output=Path(output);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    expected=inventory(seed);recorded=json.loads((output/'case-inventory.json').read_bytes())
    assert recorded==expected
    expected_by_name={row['name']:row for row in expected}
    cases={row['name']:row for row in campaign(seed)}
    counts={};entries={'prepare':0,'validate':0};seen=set();addresses={};payload_bytes=guard_bytes=0
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for line in stream:
            row=json.loads(line);name=row['name'];assert name not in seen;seen.add(name)
            wanted=expected_by_name[name];case=cases[name]
            assert {key:row[key] for key in wanted}==wanted
            assert row['normal_return'] is True
            before_guarded=[bytes.fromhex(raw) for raw in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(raw) for raw in row['after_guarded_hex']]
            assert len(before_guarded)==len(after_guarded)==3
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=[raw[GUARD:-GUARD] for raw in before_guarded]
            after=[raw[GUARD:-GUARD] for raw in after_guarded]
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            code,bodies=prediction(case['entry'],before,case['lengths'],case['fixture'])
            assert row['expected_result']==code
            equal=row['actual']==code and after==bodies
            assert equal is not row['expected_difference'],name
            before_event=json.loads(next(journal));after_event=json.loads(next(journal))
            assert before_event==dict(wanted,stage='before_call',expected_result=code)
            assert after_event==dict(wanted,stage='returned',actual=row['actual'],
                after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=row['allocation_ranges']
            assert ranges==sorted(ranges) and len(ranges)==3
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            assert sorted([address-GUARD,address+size+GUARD] for address,size in
                zip(row['addresses'],wanted['allocation_bytes'],strict=True))==ranges
            if row['reuse_of'] is not None:assert row['addresses']==addresses[row['reuse_of']]
            addresses[name]=row['addresses']
            if row['kind']!='compiled-control':
                assert after[0]==before[0] and after[1]==before[1]
                if case['entry']=='validate':assert after==before
            counts[row['kind']]=counts.get(row['kind'],0)+1;entries[row['entry']]+=1
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=6*GUARD
        assert next(journal,None) is None
    assert seen==set(expected_by_name)
    assert sum(counts.values())==len(expected)
    return dict(status='PASS',complete_records=len(seen),kinds=counts,entries=entries,
        complete_owned_payload_bytes_replayed=payload_bytes,complete_guard_bytes_replayed=guard_bytes,
        exact_seeded_inventory_replayed=True,complete_attempt_and_return_journal_replayed=True,
        all_readonly_roots_preserved=True,validation_never_writes=True,native_calls_added=0)


def prepare_only(output):
    """Pure inventory/oracle check; no native library, compiler or guest is invoked."""
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    seed=bytes(range(32));rows=campaign(seed);source=native.SOURCE.read_bytes()
    binding=native.source_binding()
    counts={};expected_results={}
    for case in rows:
        code,after=prediction(case['entry'],case['before'],case['lengths'],case['fixture'])
        assert after[:2]==case['before'][:2]
        if case['entry']=='validate':assert after==case['before']
        counts[case['kind']]=counts.get(case['kind'],0)+1
        expected_results[str(code)]=expected_results.get(str(code),0)+1
    assert counts==dict(original=2609,**{'original-witness':26,'compiled-control':26,'controlled-provider':10})
    for control in CONTROL_ROWS:
        changed=changed_source(source,control)
        assert changed!=source and changed.startswith(native.PROFILE)
    for _,fixture in PROVIDER_FIXTURES:
        changed=provider_fixture_source(fixture)
        assert changed!=native.provider_source() and changed.startswith(native.PROFILE)
    (output/'seed.bin').write_bytes(seed)
    native.write_json(output/'case-inventory.json',inventory(seed))
    report=dict(schema='heptakernel.disk-init-exec-fd-plan-prepared.v1',status='PREPARED',
        source_binding=binding,planned_owner_entries=2671,planned_kinds=counts,
        planned_caller_controls=26,planned_controlled_provider_graphs=10,
        expected_original_model_results=expected_results,all_declared_extents_fully_allocated=True,
        native_owner_calls=0,compiler_executions=0,guest_executions=0,actual_image_replacements=0,
        runtime_qualified=False,host_qualified=False,source_control_compilation_qualified=False,
        preparation_is_not_native_execution=True,full_linux_acceptance='HOLD',
        seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'))
    native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','planned_owner_entries','planned_kinds','native_owner_calls','host_qualified')}))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.prepare_only:
        assert args.native_report is None,'prepare-only does not consume or qualify native evidence'
        prepare_only(args.output)
        return
    assert args.native_report is not None,'complete host qualification requires --native-report'
    args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        default_execve_supported=False,live_image_commit_implemented=False,actual_image_replacements=0,
        guest_executions=0,privileged_host_executions=0,deliberate_memory_faults=0,
        invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
        intermediate_ready_publication_observed=False,atomic_commit_observed=False,
        nonblock_sidecar_freshness_qualified=False,provider_entries_directly_instrumented=False,
        full_linux_acceptance='HOLD',attempted_calls=0,actual_calls=0,controls=[],provider_fixtures=[])
    trace=None
    def save():native.write_json(output/'report.json',report)
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        assert built['binding']['source']['sha256']==native.SOURCE_SHA256
        report['native_report']=identity(args.native_report)
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=inputs
        tools={}
        for name in ('ld','nm','objdump'):
            selected=shutil.which(name);assert selected is not None,name
            tools[name]=identity(Path(selected).resolve())
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        original_source=native.SOURCE.read_bytes();original_provider=native.provider_source()
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        cases=campaign(seed);index={row['name']:row for row in inventory(seed)}
        native.write_json(output/'case-inventory.json',list(index.values()))
        report['seed']=identity(output/'seed.bin');report['case_inventory']=identity(output/'case-inventory.json')
        original_library,original_functions,original_readback=load_library(built['shared_library']['path'])
        retained=[(original_library,original_readback)]
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',compresslevel=6,mtime=0)
        roots_by_name={};count_by_kind={};entry_counts=dict(prepare=0,validate=0)
        original_provider_admitted=0;original_shape_refusals=0;normal_results={}
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(case,functions):
            nonlocal original_provider_admitted,original_shape_refusals
            wanted=index[case['name']]
            before,lengths=case['before'],case['lengths']
            assert all(len(raw)>=size and 0<=length<=len(raw)
                       for raw,size,length in zip(before,SIZES,lengths,strict=True))
            if case['reuse_of'] is None:
                roots=[Root(raw) for raw in before]
            else:
                roots=roots_by_name[case['reuse_of']]
                for root,raw in zip(roots,before,strict=True):root.reset(raw)
            assert [root.read() for root in roots]==before
            addresses=[root.pointer for root in roots]
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
            expected,bodies=prediction(case['entry'],before,lengths,case['fixture'])
            before_guarded=[root.owner.raw for root in roots]
            report['attempted_calls']+=1;journal(dict(wanted,stage='before_call',expected_result=expected))
            arguments=[value for root,length in zip(roots,lengths,strict=True) for value in (root.pointer,length)]
            actual=int(functions[case['entry']](*arguments))
            report['actual_calls']+=1
            after_guarded=[root.owner.raw for root in roots]
            journal(dict(wanted,stage='returned',actual=actual,after_guarded_sha256=list(map(sha,after_guarded))))
            row=dict(wanted,actual=actual,expected_result=expected,normal_return=True,
                addresses=addresses,allocation_ranges=ranges,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded])
            trace.write((json.dumps(row,sort_keys=True)+'\n').encode());trace.flush()
            after=[root.read() for root in roots]
            equal=actual==expected and after==bodies
            assert equal is not wanted['expected_difference'],(case['name'],actual,expected,
                [sha(raw) for raw in after],[sha(raw) for raw in bodies])
            if case['kind']!='compiled-control':
                assert after[0]==before[0] and after[1]==before[1]
                if case['entry']=='validate':assert after==before
                if tuple(lengths)!=SIZES:
                    assert after==before;original_shape_refusals+=1
                elif case['entry']=='prepare' and preflight(before[0],before[1])!=0:
                    assert after==before
                if case['kind']!='controlled-provider' and case['entry']=='prepare' and tuple(lengths)==SIZES and preflight(before[0],before[1])==0:
                    original_provider_admitted+=1
                normal_results[str(actual)]=normal_results.get(str(actual),0)+1
            roots_by_name[case['name']]=roots
            count_by_kind[case['kind']]=count_by_kind.get(case['kind'],0)+1;entry_counts[case['entry']]+=1
            return dict(actual=actual,expected_result=expected,difference_observed=not equal,
                full_owned_root_bytes_compared=sum(map(len,after)),guard_bytes_compared=6*GUARD,
                normal_return=True,readonly_request_and_live_preserved=after[:2]==before[:2])

        # Execute original graph first; control witness rows retain its complete original provider.
        for case in cases:
            if case['kind'] in ('original','original-witness'):execute(case,original_functions)
        def linked_graph(directory,caller,provider):
            admission=directory/'admission';admission.mkdir()
            graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),admission,
                [Path(caller['path']),Path(provider['path'])],exported=native.EXPORT,
                expected_object_sha256=[caller['object_sha256'],provider['object_sha256']])
            gate=graph['prelink']
            assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(2,4,1,24,0)
            assert gate['admitted_object_sha256']==[caller['object_sha256'],provider['object_sha256']]
            assert gate['immutable_link_inputs'] is True and gate['linux_memfd_seals']==15
            return dict(graph=graph,library=identity(graph['linked']['path']),
                whole_text_binding=native.text_bindings(caller,provider,graph['linked']['path']))
        case_by_name={case['name']:case for case in cases}
        for number,control in enumerate(CONTROL_ROWS):
            directory=output/f'caller-control-{number:02d}';directory.mkdir()
            source=changed_source(original_source,control)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],source,name='control')
            native.inspect_object(compiled,'caller')
            assert compiled['abi']==built['caller']['abi']
            linked=linked_graph(directory,compiled,built['provider'])
            library,functions,reread=load_library(linked['library']['path']);retained.append((library,reread))
            observed=execute(case_by_name['control/'+control['name']],functions)
            assert observed['difference_observed'] is True
            report['controls'].append(dict(name=control['name'],source_change=control,
                compiled=compiled,linked=linked,observation=observed,
                original_provider_preserved=True,normal_return_only=True))
            print(json.dumps(dict(stage='caller-control',index=number,name=control['name'],status='REJECTED_BY_ORACLE')),flush=True)
            save()
        for number,(name,fixture) in enumerate(PROVIDER_FIXTURES):
            directory=output/f'provider-fixture-{number:02d}';directory.mkdir()
            source=provider_fixture_source(fixture)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],source,name='provider-fixture')
            native.inspect_object(compiled,'provider')
            assert compiled['abi']==built['provider']['abi']
            linked=linked_graph(directory,built['caller'],compiled)
            library,functions,reread=load_library(linked['library']['path']);retained.append((library,reread))
            observed=execute(case_by_name['provider/'+name],functions)
            assert observed['difference_observed'] is False
            report['provider_fixtures'].append(dict(name=name,fixture=fixture,compiled=compiled,
                linked=linked,observation=observed,caller_is_original=True,
                original_provider_is_replaced_only_in_control_graph=True,
                actual_live_image_effects=0,normal_return_only=True))
            print(json.dumps(dict(stage='provider-fixture',index=number,name=name,status='OBSERVED')),flush=True)
            save()
        trace.close();trace=None
        replay=verify_saved(output)
        assert report['attempted_calls']==report['actual_calls']==len(cases)
        assert replay['complete_records']==len(cases) and replay['kinds']==count_by_kind and replay['entries']==entry_counts
        assert len(report['controls'])==len(CONTROL_ROWS)==26
        assert len(report['provider_fixtures'])==len(PROVIDER_FIXTURES)==10
        assert count_by_kind['original-witness']==count_by_kind['compiled-control']==26
        assert count_by_kind['controlled-provider']==10
        native.verify(built)
        assert identity(args.native_report)==report['native_report']
        for library,reread in retained:reread()
        for row in report['controls']+report['provider_fixtures']:
            compiled=row['compiled'];path=Path(compiled['path'])
            expected=(changed_source(original_source,row['source_change']) if 'source_change' in row else
                      provider_fixture_source(row['fixture']))
            assert path.with_suffix('.hepta').read_bytes()==expected
            assert compiled['source_sha256']==sha(expected) and compiled['compiler_sha256']==built['compilers']['disjoint']['sha256']
            role='caller' if 'source_change' in row else 'provider'
            native.inspect_object(compiled,role)
            for generation in range(2):
                name='control' if role=='caller' else 'provider-fixture'
                assert path.with_name(f'{name}.compile-{generation}.stdout').read_bytes()==path.read_bytes()
                assert path.with_name(f'{name}.compile-{generation}.stderr').read_bytes()==b''
            caller,provider=(compiled,built['provider']) if role=='caller' else (built['caller'],compiled)
            linked=row['linked']
            assert identity(linked['library']['path'])==linked['library']
            assert native.text_bindings(caller,provider,linked['library']['path'])==linked['whole_text_binding']
            gate=linked['graph']['prelink'];admission=Path(linked['library']['path']).parents[1]
            for filename,key in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
                assert sha((admission/filename).read_bytes())==gate[key]
        for row in tools.values():assert identity(row['path'])==row
        assert native.SOURCE.read_bytes()==original_source and native.provider_source()==original_provider
        assert {str(path.relative_to(ROOT)) for path in source_paths()}==set(inputs)
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert identity(output/'seed.bin')==report['seed']
        assert identity(output/'case-inventory.json')==report['case_inventory']
        artifacts={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        native.write_json(output/'artifacts.json',artifacts)
        assert all(identity(output/name)==row for name,row in artifacts.items())
        categories={}
        for case in cases:
            if case['kind']=='original':categories[case['category']]=categories.get(case['category'],0)+1
        report.update(status='PASS',actual_owner_entry_calls=len(cases),entry_calls=entry_counts,
            original_graph_entry_calls=count_by_kind['original']+count_by_kind['original-witness'],
            original_campaign_calls=count_by_kind['original'],original_control_witness_calls=26,
            compiled_caller_control_calls=26,controlled_provider_graph_calls=10,
            compiled_normal_return_source_variants=36,call_kinds=count_by_kind,
            original_provider_admitted_entries=original_provider_admitted,
            original_shape_refusals=original_shape_refusals,normal_results=normal_results,categories=categories,
            combined_graph=dict(objects=2,records=4,relocations=1,object_capacity=24),
            complete_readback=replay,readback_adds_native_calls=False,
            full_declared_buffer_extents_allocated=True,logical_root_bytes_per_exact_call=sum(SIZES),
            guard_bytes_per_call=6*GUARD,all_readonly_live_bytes_preserved=True,
            complete_private_plan_and_release_packet_compared=True,
            snapshot_freshness_is_not_atomic_commit=True,preflight_refusal_preserves_existing_ready=True,
            private_provider_failure_and_linux_errno_distinguished=True,
            host_observes_only_terminal_state=True,shape_payload_read_order_observed=False,
            actual_pathname_elf_argv_envp_admission=False,actual_mapping_or_fd_publications=0,
            actual_privileged_exec_calls=0,default_syscall59_route_changed=False,
            full_runtime_callback_stack_qualification_pending=True,
            trace=identity(output/'calls.jsonl.gz'),attempts=identity(output/'attempts.jsonl'),
            artifact_manifest=identity(output/'artifacts.json'),
            all_sources_objects_loaded_text_and_saved_roots_reread=True,
            all_compilers_linker_decoder_and_python_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if trace is not None:trace.close()
        save()
    print(json.dumps({key:report[key] for key in ('status','actual_owner_entry_calls','entry_calls',
        'original_provider_admitted_entries','compiled_caller_control_calls',
        'controlled_provider_graph_calls','guest_executions','runtime_qualified')},sort_keys=True))

if __name__=='__main__':main()
