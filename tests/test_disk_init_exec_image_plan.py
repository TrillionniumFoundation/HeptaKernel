#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Private exec image plans on complete owned buffers; no process or fault execution."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec image-plan host qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_image_plan_build_support as native
import test_disk_init_exec_fd_plan as fd_model
import test_disk_init_elf_pages as page_model
import test_elf64_load_segments as elf_model
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
INPUT,PLAN,GUARD=9072,43752,64
READY=0x31474d4958454b48
SCHEMA='heptakernel.disk-init-exec-image-plan-host.v1'
word,put=fd_model.word,fd_model.put
REGIONS=((0,128),(128,18384),(18512,32),(18544,40),(18584,64),(18648,4136),(22784,20480),(43264,488))

def shaped_bytes(seed,name,count):
    return hashlib.shake_256(seed+name.encode()).digest(count)

def authored_image(seed,*,code_bytes=512,entry=None):
    assert 176<=code_bytes<=4096
    raw=bytearray(shaped_bytes(seed,'elf',4096))
    raw[:64]=bytes(64);raw[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    if entry is None:entry=0x40000000+code_bytes-1
    struct.pack_into('<HHIQQQIHHHHHH',raw,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',raw,64,1,5,0,0x40000000,0x40000000,code_bytes,4096,4096)
    struct.pack_into('<IIQQQQQQ',raw,120,1,6,4096,0x40004000,0x40004000,0,16384,4096)
    assert elf_model.reference(raw)==0
    return bytes(raw)

def fixture_input(seed,*,candidate=1,pattern=(1,1,2,2,3,3,4,4),mask=0x55,epoch=1,
                  candidate_epochs=(11,29),code_bytes=512,active=0):
    live=bytearray(fd_model.state(seed,pattern,mask,epoch=epoch,candidate_epochs=candidate_epochs,active=active))
    for inode in (1,2):
        at=fd_model.inode_at(inode);put(live,at+8,4096)
        live[at+16:at+4112]=authored_image(seed+bytes([inode]),code_bytes=code_bytes)
    assert fd_model.canonical(live)
    return fd_model.request(live,candidate=candidate)+bytes(live)

def layout_reference(image,metadata):
    actual=struct.pack('<4Q',word(image,24),word(image,32),
        int.from_bytes(image[54:56],'little'),int.from_bytes(image[56:58],'little'))
    if metadata!=actual or word(metadata,8)!=64 or word(metadata,16)!=56 or word(metadata,24)!=2:
        return 2,None
    first=struct.unpack_from('<IIQQQQQQ',image,64)
    second=struct.unpack_from('<IIQQQQQQ',image,120)
    if (int.from_bytes(image[16:18],'little')!=2 or
        first[:4]!=(1,5,0,0x40000000) or first[5]<176 or first[6]!=4096 or
        second[:4]!=(1,6,4096,0x40004000) or second[6]!=16384):
        return 8,None
    return 0,struct.pack('<5Q',0x40002000,word(metadata,0),0x40000040,56,2)

def prepare_model(input_bytes,fixture=None):
    assert len(input_bytes)==INPUT
    q,live=input_bytes[:48],input_bytes[48:]
    plan=bytearray(PLAN);stages=['fd_plan']
    if fixture and fixture['role']=='fd_plan':
        plan[128]=0xa4;fd_status=fixture['status']&MASK
    else:
        fd_status=fd_model.preflight(q,live)&MASK
        if not fd_status:
            fd_status,transaction=fd_model.transaction_bytes(q,live)
            fd_status&=MASK
            plan[128:18512]=transaction
    put(plan,88,fd_status)
    if fd_status:return fd_status,bytes(plan),stages
    inode=word(q,24);candidate=fd_model.inode_at(inode)
    if word(live,candidate+8)!=4096:return (-8)&MASK,bytes(plan),stages
    image=live[candidate+16:candidate+4112]
    plan[18688:22784]=image
    stages.append('metadata')
    if fixture and fixture['role']=='metadata':
        plan[18512]=0xa1;plan[18591]=0xc3
        status=fixture['status']&0xffffffff
    else:
        status=elf_model.reference(image)
        if status==0:
            plan[18512:18544]=struct.pack('<4Q',word(image,24),word(image,32),
                int.from_bytes(image[54:56],'little'),int.from_bytes(image[56:58],'little'))
    put(plan,96,status)
    if status:return (-8)&MASK,bytes(plan),stages
    stages.append('layout')
    if fixture and fixture['role']=='layout':
        plan[18544]=0xb2;status=fixture['status']&0xffffffff
    else:
        status,stack_request=layout_reference(image,plan[18512:18544])
        if not status:plan[18544:18584]=stack_request
    put(plan,104,status)
    if status:return (-8)&MASK,bytes(plan),stages
    stages.append('pages')
    if fixture and fixture['role']=='pages':
        plan[18648]=0xd1;plan[26897]=0xe2;plan[-1]=0xf3
        status=fixture['status']&0xffffffff
    else:
        failure=fixture['index'] if fixture and fixture['role']=='fill' else None
        status,envelope,materialized,work=page_model.expected(
            plan[18648:22784],plan[22784:43264],plan[43264:43752],fill_failure=failure)
        plan[18648:22784]=envelope;plan[22784:43264]=materialized;plan[43264:43752]=work
    put(plan,112,status)
    if status:return (-5)&MASK,bytes(plan),stages
    header=(READY,1,INPUT,PLAN,inode,word(q,32),word(q,16),4096,word(plan,18512),
        word(plan,18560),word(plan,18544),0,0,0,0,0)
    plan[:128]=struct.pack('<16Q',*header)
    return 0,bytes(plan),stages

def prediction(entry,before,lengths,fixture=None):
    sizes=(INPUT,PLAN) if entry=='prepare' else (INPUT,PLAN,PLAN)
    assert len(before)==len(lengths)==len(sizes)
    assert all(len(raw)>=max(size,length) for raw,size,length in zip(before,sizes,lengths,strict=True))
    if tuple(lengths)!=sizes:
        return (-22)&MASK,tuple(before),dict(stages=[],recomputed=False)
    if entry=='prepare':
        status,plan,stages=prepare_model(before[0][:INPUT],fixture)
        return status,(before[0],plan+before[1][PLAN:]),dict(stages=stages,recomputed=True)
    input_bytes,plan,work=before
    header={0:READY,8:1,16:INPUT,24:PLAN,88:0,96:0,104:0,112:0,120:0}
    if any(word(plan,at)!=value for at,value in header.items()):
        return (-22)&MASK,tuple(before),dict(stages=[],recomputed=False)
    if input_bytes[:INPUT]!=plan[192:9264]:
        return (-11)&MASK,tuple(before),dict(stages=[],recomputed=False)
    status,rebuilt,stages=prepare_model(input_bytes[:INPUT],fixture)
    returned=0 if status==0 and rebuilt==plan[:PLAN] else (-5)&MASK
    return returned,(input_bytes,plan,rebuilt+work[PLAN:]),dict(stages=stages,recomputed=True)

def provider_fixtures():
    rows=[]
    for status in (1,1<<32,MASK,(-75)&MASK):
        rows.append(dict(name='fd-status-'+str(status),role='fd_plan',status=status))
    for role in ('metadata','layout','pages'):
        for status in (1,0x80000000,0xffffffff):
            rows.append(dict(name=role+'-status-'+str(status),role=role,status=status))
    rows.append(dict(name='metadata-zero-inconsistent',role='metadata',status=0))
    for index in range(5):
        rows.append(dict(name='fill-refusal-'+str(index),role='fill',index=index))
    assert len(rows)==19
    return rows

def changed_word(raw,at,value):
    out=bytearray(raw);put(out,at,value);return bytes(out)

def changed_byte(raw,at):
    out=bytearray(raw);out[at]^=0x80;return bytes(out)

def planned_cases(seed):
    rows=[]
    def add(name,entry,before,category,lengths=None,reuse=None):
        sizes=(INPUT,PLAN) if entry=='prepare' else (INPUT,PLAN,PLAN)
        if lengths is None:lengths=sizes
        row=dict(name=name,entry=entry,before=tuple(map(bytes,before)),lengths=tuple(lengths),
            category=category,kind='original',fixture=None,control=None,reuse=reuse or {})
        assert all(len(raw)>=max(size,length) for raw,size,length in zip(row['before'],sizes,lengths,strict=True))
        rows.append(row);return row
    patterns=((1,1,2,2,3,3,4,4),(1,1,1,1,1,1,1,1),
        (1,2,3,4,5,6,7,8),(1,0,2,0,3,0,4,0))
    epochs=(1,0xffffffff,0x100000000,1<<63,MASK-1)
    code_sizes=(176,177,255,512,1024,2048,4095,4096)
    for candidate in (1,2):
        for mask in range(256):
            name=f'matrix-{candidate}-{mask}'
            current=fixture_input(seed+name.encode(),candidate=candidate,mask=mask,
                pattern=patterns[mask%4],epoch=epochs[mask%len(epochs)],
                candidate_epochs=(0,MASK) if mask&16 else (11,29),
                code_bytes=code_sizes[mask%8],active=(0,1,2)[mask%3])
            dirty=shaped_bytes(seed,name,PLAN)
            status,ready,_=prepare_model(current);assert status==0,name
            add(name+'/prepare','prepare',(current,dirty),'fd-mask-and-private-image')
            add(name+'/validate','validate',(current,ready,dirty),'actual-prepared-plan-validation',
                reuse={'0':[name+'/prepare',0],'1':[name+'/prepare',1]})
    base=fixture_input(seed,mask=0x55);dirty=shaped_bytes(seed,'baseline',PLAN)
    code,ready,_=prepare_model(base);assert code==0
    for index in range(8):
        name=f'replay-{index}'
        add(name+'/first','prepare',(base,dirty),'same-allocation-repeat')
        add(name+'/second','prepare',(base,ready),'same-allocation-repeat',
            reuse={'0':[name+'/first',0],'1':[name+'/first',1]})
        add(name+'/validate','validate',(base,ready,dirty),'same-allocation-repeat',
            reuse={'0':[name+'/second',0],'1':[name+'/second',1]})
        add(name+'/revalidate','validate',(base,ready,ready),'same-allocation-repeat',
            reuse={'0':[name+'/validate',0],'1':[name+'/validate',1],'2':[name+'/validate',2]})
    for entry,sizes,roots in (('prepare',(INPUT,PLAN),(base,dirty)),
                              ('validate',(INPUT,PLAN,PLAN),(base,ready,dirty))):
        for root,size in enumerate(sizes):
            for length in (0,1,size-1,size+1,size+8):
                lengths=list(sizes);lengths[root]=length
                before=[raw+shaped_bytes(seed,f'{entry}-{root}-{i}',max(0,lengths[i]-len(raw)))
                    for i,raw in enumerate(roots)]
                add(f'shape-{entry}-{root}-{length}',entry,before,'fully-allocated-shape',lengths)
        add('shape-'+entry+'-all-zero',entry,roots,'fully-allocated-shape',[0]*len(sizes))
        before=[raw+shaped_bytes(seed,f'tail-{entry}-{i}',33) for i,raw in enumerate(roots)]
        add('allocated-tail-'+entry,entry,before,'declared-root-preserves-allocation-tail')
    for offset,values in ((0,(0,2,1<<32)),(8,(0,60,59+(1<<32))),
                          (16,(0,2,1<<63)),(24,(0,3,MASK)),(32,(0,12,MASK)),(40,(1,1<<63))):
        for value in values:
            add(f'request-{offset}-{value}','prepare',(changed_word(base,offset,value),dirty),'request-and-epoch')
    live=base[48:]
    for offset,value in ((8992,0),(9000,0),(9008,3),(9016,1),(384+40,99),
                         (384,0),(384+8,3),(384+16,1<<63),(384+24,0),(384+32,2048),
                         (8,9),(16,4),(24,1),(256,word(live,0)+1),(264,2)):
        add(f'canonical-{offset}','prepare',(base[:48]+changed_word(live,offset,value),dirty),'full-canonical-admission')
    for candidate in (1,2):
        current=fixture_input(seed,candidate=candidate)
        at=48+fd_model.inode_at(candidate)+8
        for size in (0,1,175,176,4095,4097,4096+(1<<32),MASK):
            add(f'candidate-size-{candidate}-{size}','prepare',
                (changed_word(current,at,size),dirty),'exact-4096-candidate-extent')
    for access in (2,3):
        for mask in (0,255):
            original=fixture_input(seed,mask=mask)
            live=fd_model.with_access(original[48:],1,access)
            add(f'writer-{access}-{mask}','prepare',(fd_model.request(live)+live,dirty),'writer-before-cloexec')
    for category,live in (
        ('exec',changed_word(base[48:],9000,MASK)),
        ('selected-fd',changed_word(changed_word(base[48:],0,MASK),256,MASK)),
        ('selected-ofd',changed_word(base[48:],384,MASK))):
        add('headroom-'+category,'prepare',(fd_model.request(live)+live,dirty),'generation-headroom')
    for offset in range(176):
        current=changed_byte(base,48+fd_model.inode_at(1)+16+offset)
        add(f'elf-header-byte-{offset}','prepare',(current,dirty),'elf-admission-and-fixed-layout')
    for offset,value in ((24,0x40000000),(24,0x40000000+511),(24,0x40000000+512),
                         (24,0x40000000+(1<<32)),(32,64+(1<<32)),(96,4096),(104,8192),
                         (128,4096+(1<<32)),(152,1),(160,16384+(1<<32))):
        current=changed_word(base,48+fd_model.inode_at(1)+16+offset,value)
        add(f'elf-field-{offset}-{value}','prepare',(current,dirty),'full-u64-elf-geometry')
    # Every input word, including both complete file extents, must participate in freshness.
    for offset in range(0,INPUT,8):
        add(f'freshness-word-{offset}','validate',(changed_byte(base,offset+7),ready,dirty),
            'complete-input-freshness')
    for offset in range(0,4096,8):
        add(f'candidate-copy-word-{offset}','validate',
            (base,changed_byte(ready,18688+offset+7),dirty),'complete-candidate-copy-validation')
    offsets=set(range(0,128,8))
    offsets.update(128+at for at in (0,8,16,24,32,40,48,56,64,104,112,9128,9136,18152,18160))
    offsets.update(range(128+18168,128+18384,8))
    offsets.update(range(128+9136,128+9136+768,8))
    offsets.update(range(18512,18688,8))
    offsets.update(range(43264,43752,8))
    offsets.update((PLAN-1,128+9136+768,128+9136+4880,128+9136+8992,128+9136+9016))
    for page in range(5):
        offsets.update(22784+page*4096+at for at in (0,1,7,8,64,2048,4088,4095))
    for offset in sorted(offsets):
        add(f'plan-byte-{offset}','validate',(base,changed_byte(ready,offset),dirty),
            'complete-private-plan-and-padding')
    # A shape-valid preflight refusal overwrites an old private READY plan with a cleared failed plan.
    bad=changed_word(base,16,2)
    add('old-ready-refused-prepare','prepare',(bad,ready),'old-ready-private-failure')
    return rows

CONTROL_ROWS=(
 ('prepare-input-long',native.EXPORT,'v2:usize = const() {"value":9072}','v2:usize = const() {"value":9073}','input-long'),
 ('prepare-plan-long',native.EXPORT,'v5:usize = const() {"value":43752}','v5:usize = const() {"value":43753}','plan-long'),
 ('prepare-shape-errno',native.EXPORT,'v38:u64 = const() {"value":18446744073709551594}','v38:u64 = const() {"value":18446744073709551593}','shape'),
 ('retain-last-private-byte',native.EXPORT,'v9:usize = const() {"value":43752}','v9:usize = const() {"value":43751}','valid'),
 ('wrong-candidate-selection','eip_candidate','v4:bool = compare.eq(v2,v3)','v4:bool = compare.ne(v2,v3)','valid'),
 ('short-candidate-copy','eip_candidate','v15:u64 = const() {"value":4096}','v15:u64 = const() {"value":4095}','valid'),
 ('accept-short-file','eip_candidate','v13:bool = compare.eq(v11,v12)','v13:bool = compare.le(v11,v12)','short-file'),
 ('ignore-fd-refusal',native.EXPORT,'v15:bool = compare.eq(v11,v14)','v15:bool = compare.eq(v14,v14)','stale'),
 ('fd-diagnostic-offset',native.EXPORT,'v12:u64 = const() {"value":88}','v12:u64 = const() {"value":80}','stale'),
 ('ignore-metadata-refusal',native.EXPORT,'v24:bool = compare.eq(v19,v23)','v24:bool = compare.eq(v23,v23)','bad-magic'),
 ('metadata-diagnostic-offset',native.EXPORT,'v21:u64 = const() {"value":96}','v21:u64 = const() {"value":97}','bad-magic'),
 ('ignore-layout-refusal',native.EXPORT,'v30:bool = compare.eq(v25,v29)','v30:bool = compare.eq(v29,v29)','dynamic-elf'),
 ('wrong-enoexec',native.EXPORT,'v39:u64 = const() {"value":18446744073709551608}','v39:u64 = const() {"value":18446744073709551607}','bad-magic'),
 ('wrong-ready','eip_publish','v37:u64 = const() {"value":3550891808613813064}','v37:u64 = const() {"value":3550891808613813065}','valid'),
 ('wrong-inode-epoch','eip_publish','v14:u64 = const() {"value":32}','v14:u64 = const() {"value":16}','valid'),
 ('wrong-entry','eip_publish','v25:u64 = const() {"value":18512}','v25:u64 = const() {"value":18520}','valid'),
 ('wrong-phdr','eip_publish','v29:u64 = const() {"value":18560}','v29:u64 = const() {"value":18552}','valid'),
 ('wrong-stack-base','eip_publish','v33:u64 = const() {"value":18544}','v33:u64 = const() {"value":18552}','valid'),
 ('wrong-fd-view','eip_fd','v8:usize = const() {"value":18384}','v8:usize = const() {"value":18383}','valid'),
 ('wrong-metadata-view','eip_metadata','v5:usize = const() {"value":32}','v5:usize = const() {"value":31}','valid'),
 ('wrong-layout-view','eip_layout','v8:usize = const() {"value":40}','v8:usize = const() {"value":39}','valid'),
 ('wrong-pages-view','eip_pages','v8:usize = const() {"value":488}','v8:usize = const() {"value":487}','valid'),
 ('nonzero-prepared-result','eip_publish','v40:u64 = const() {"value":0}','v40:u64 = const() {"value":1}','valid'),
 ('validate-input-long',native.VALIDATE,'v2:usize = const() {"value":9072}','v2:usize = const() {"value":9073}','validate-input-long'),
 ('validate-plan-long',native.VALIDATE,'v5:usize = const() {"value":43752}','v5:usize = const() {"value":43753}','validate-plan-long'),
 ('validate-work-long',native.VALIDATE,'v8:usize = const() {"value":43752}','v8:usize = const() {"value":43753}','validate-work-long'),
 ('ignore-header-reserved','eip_header','v46:bool = bool.and(v41,v45)','v46:bool = bool.and(v41,v41)','validate-header'),
 ('short-freshness',native.VALIDATE,'v15:u64 = const() {"value":9072}','v15:u64 = const() {"value":9071}','validate-stale'),
 ('wrong-freshness-errno',native.VALIDATE,'v27:u64 = const() {"value":18446744073709551605}','v27:u64 = const() {"value":18446744073709551604}','validate-stale'),
 ('short-plan-comparison',native.VALIDATE,'v23:u64 = const() {"value":43752}','v23:u64 = const() {"value":43751}','validate-tail'),
 ('wrong-rebuild-errno',native.VALIDATE,'v28:u64 = const() {"value":18446744073709551611}','v28:u64 = const() {"value":18446744073709551610}','validate-tail'),
 ('wrong-validate-shape-errno',native.VALIDATE,'v26:u64 = const() {"value":18446744073709551594}','v26:u64 = const() {"value":18446744073709551593}','validate-shape'),
)
assert len(CONTROL_ROWS)==32 and len({row[0] for row in CONTROL_ROWS})==32

def changed_source(source,control):
    _,function,old,new,_=control
    pattern=rb'(?ms)^fn '+re.escape(function.encode())+rb'\(.*?^end\n'
    matches=list(re.finditer(pattern,source));assert len(matches)==1,function
    start,end=matches[0].span();body=source[start:end]
    assert body.count(old.encode())==1,(function,old)
    return source[:start]+body.replace(old.encode(),new.encode(),1)+source[end:]

def control_witness(seed,name,kind):
    current=fixture_input(seed,code_bytes=4096)
    # The short-copy witness must differ even when the random final file byte was zero.
    current=current[:4927]+b'\x5a'+current[4928:]
    dirty=shaped_bytes(seed,'control-dirty',PLAN-1)+b'\x7f'
    entry='prepare';lengths=(INPUT,PLAN);before=(current,dirty)
    if kind=='input-long':before=(current+b'\xa8',dirty);lengths=(INPUT+1,PLAN)
    elif kind=='plan-long':before=(current,dirty+b'\xb9');lengths=(INPUT,PLAN+1)
    elif kind=='shape':lengths=(INPUT-1,PLAN)
    elif kind=='stale':before=(changed_word(current,16,2),dirty)
    elif kind=='short-file':before=(changed_word(current,48+776,4095),dirty)
    elif kind=='bad-magic':before=(changed_byte(current,832),dirty)
    elif kind=='dynamic-elf':
        bad=bytearray(current);bad[832+16:832+18]=(3).to_bytes(2,'little');before=(bytes(bad),dirty)
    elif kind.startswith('validate'):
        entry='validate';status,ready,_=prepare_model(current);assert status==0
        lengths=(INPUT,PLAN,PLAN);before=(current,ready,dirty)
        if kind=='validate-input-long':before=(current+b'\xa8',ready,dirty);lengths=(INPUT+1,PLAN,PLAN)
        elif kind=='validate-plan-long':before=(current,ready+b'\xb9',dirty);lengths=(INPUT,PLAN+1,PLAN)
        elif kind=='validate-work-long':before=(current,ready,dirty+b'\xca');lengths=(INPUT,PLAN,PLAN+1)
        elif kind=='validate-header':before=(current,changed_word(ready,120,1),dirty)
        elif kind=='validate-stale':before=(changed_byte(current,INPUT-1),ready,dirty)
        elif kind=='validate-tail':before=(current,changed_byte(ready,PLAN-1),dirty)
        elif kind=='validate-shape':lengths=(INPUT-1,PLAN,PLAN)
        else:raise AssertionError(kind)
    else:assert kind=='valid',kind
    return dict(name=name,entry=entry,before=before,lengths=lengths,category='normal-source-control',
        kind='original-witness',fixture=None,control=None,reuse={})

def provider_fixture_source(fixture):
    role=fixture['role']
    if role=='fill':return page_model.refusal_fill_source(fixture['index'])
    original=native.provider_sources()[role]
    symbol=('native_disk_init_elf_pages' if role=='pages' else native.RECORDS[role][0][0])
    assert role in ('fd_plan','metadata','layout','pages')
    text=original.decode();marker='fn '+symbol+'('
    assert text.count(marker)==1
    text=text.replace(marker,'fn image_fixture_original_'+role+'(',1)
    if role=='fd_plan':
        signature='a:readbuf,b:readbuf,c:mutbuf';result='u64'
        writes=(('c',0,0xa4),)
    elif role=='metadata':
        signature='a:readbuf,b:mutbuf,c:mutbuf';result='u32'
        writes=(('b',0,0xa1),('c',7,0xc3))
    elif role=='layout':
        signature='a:readbuf,b:readbuf,c:mutbuf';result='u32'
        writes=(('c',0,0xb2),)
    else:
        signature='a:mutbuf,b:mutbuf,c:mutbuf';result='u32'
        writes=(('a',0,0xd1),('b',4113,0xe2),('c',487,0xf3))
    body=[f'fn {symbol}({signature}) -> ({result}) effects(read,write,trap) entry(start)',
          f'block start({signature})']
    for index,(root,offset,value) in enumerate(writes):
        body.extend((f'  at{index}:usize = const() {{"value":{offset}}}',
            f'  value{index}:u8 = const() {{"value":{value}}}',
            f'  _ = buffer.store({root},at{index},value{index})'))
    body.extend((f'  status:{result} = const() {{"value":{fixture["status"]}}}','  ret(status)','end'))
    # Keep existing imports before all function definitions. The retained original private
    # functions preserve each old external call record and relocation count.
    first=text.index('\nfn ')+1
    return (text[:first]+'\n'.join(body)+'\n'+text[first:]).encode()

def campaign(seed):
    rows=planned_cases(seed)
    for control in CONTROL_ROWS:
        case=control_witness(seed,'witness/'+control[0],control[4]);case['control']=control[0]
        rows.append(case)
        rows.append(dict(case,name='control/'+control[0],kind='compiled-control'))
    for fixture in provider_fixtures():
        case=control_witness(seed,'provider/'+fixture['name'],'valid')
        case.update(kind='controlled-provider',fixture=fixture,control=fixture['name'],
            category='separately-compiled-provider-fixture')
        rows.append(case)
    assert len(rows)==len({row['name'] for row in rows})
    return rows

def inventory_from_cases(rows):
    return [dict(name=row['name'],entry=row['entry'],kind=row['kind'],category=row['category'],
        lengths=list(row['lengths']),allocation_bytes=list(map(len,row['before'])),
        before_sha256=list(map(sha,row['before'])),reuse=row['reuse'],
        fixture=row['fixture'],control=row['control'],
        expected_difference=row['kind']=='compiled-control') for row in rows]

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

def load_library(path):
    path=Path(path);raw=path.read_bytes();parsed=elf(raw);section=parsed['sections']['.text']
    library=C.CDLL(str(path));exports={}
    for key,name,roots in (('prepare',native.EXPORT,2),('validate',native.VALIDATE,3)):
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64]*roots;function.restype=C.c_uint64
        exports[key]=function
    base=C.cast(exports['prepare'],C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    assert C.cast(exports['validate'],C.c_void_p).value==base+parsed['symbols'][native.VALIDATE]['value']
    digest=sha(raw)
    def reread():
        assert sha(path.read_bytes())==digest
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread();return library,exports,reread

def source_paths():
    paths={*native.source_paths(),ROOT/'docs/native-disk-init-exec-image-plan-host.md'}
    pending=[Path(__file__).resolve()];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[item.name for item in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+item.name for item in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def verify_saved(output):
    """Independent complete-byte replay adds zero native, compiler or guest entries."""
    output=Path(output);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    cases=campaign(seed);inventory=inventory_from_cases(cases)
    assert json.loads((output/'case-inventory.json').read_bytes())==inventory
    wanted_by_name={row['name']:row for row in inventory}
    cases_by_name={row['name']:row for row in cases}
    retain={reference[0] for case in cases for reference in case['reuse'].values()}
    addresses={};terminal={};seen=set();counts={};entries={'prepare':0,'validate':0}
    payload_bytes=guard_bytes=reused_roots=0
    with gzip.open(output/'calls.jsonl.gz','rt') as stream,(output/'attempts.jsonl').open() as journal:
        for line in stream:
            row=json.loads(line);name=row['name'];assert name not in seen;seen.add(name)
            wanted=wanted_by_name[name];case=cases_by_name[name]
            assert {key:row[key] for key in wanted}==wanted
            assert row['normal_return'] is True
            before_guarded=[bytes.fromhex(raw) for raw in row['before_guarded_hex']]
            after_guarded=[bytes.fromhex(raw) for raw in row['after_guarded_hex']]
            root_count=2 if case['entry']=='prepare' else 3
            assert len(before_guarded)==len(after_guarded)==root_count
            for raw,size in zip(before_guarded+after_guarded,wanted['allocation_bytes']*2,strict=True):
                assert len(raw)==size+2*GUARD
                assert raw[:GUARD]==b'\x69'*GUARD and raw[-GUARD:]==b'\xb7'*GUARD
            before=tuple(raw[GUARD:-GUARD] for raw in before_guarded)
            after=tuple(raw[GUARD:-GUARD] for raw in after_guarded)
            assert before==case['before'] and list(map(sha,before))==wanted['before_sha256']
            code,bodies,info=prediction(case['entry'],before,case['lengths'],case['fixture'])
            assert row['expected_result']==code and row['model_path']==info
            equal=row['actual']==code and after==bodies
            assert equal is not wanted['expected_difference'],name
            assert after[0]==before[0]
            if case['entry']=='validate':assert after[1]==before[1]
            assert json.loads(next(journal))==dict(wanted,stage='before_call',expected_result=code)
            assert json.loads(next(journal))==dict(wanted,stage='returned',actual=row['actual'],
                after_guarded_sha256=list(map(sha,after_guarded)))
            ranges=row['allocation_ranges']
            assert ranges==sorted(ranges) and len(ranges)==root_count
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            assert sorted([address-GUARD,address+size+GUARD] for address,size in
                zip(row['addresses'],wanted['allocation_bytes'],strict=True))==ranges
            for index,(previous,root) in case['reuse'].items():
                assert row['addresses'][int(index)]==addresses[previous][root]
                assert before[int(index)]==terminal[previous][root]
                reused_roots+=1
            if name in retain:addresses[name]=row['addresses'];terminal[name]=after
            counts[row['kind']]=counts.get(row['kind'],0)+1;entries[row['entry']]+=1
            payload_bytes+=sum(wanted['allocation_bytes']);guard_bytes+=root_count*2*GUARD
        assert next(journal,None) is None
    assert seen==set(wanted_by_name) and sum(counts.values())==len(cases)==3336
    return dict(status='PASS',complete_records=len(seen),kinds=counts,entries=entries,
        complete_owned_payload_bytes_replayed=payload_bytes,complete_guard_bytes_replayed=guard_bytes,
        complete_before_and_after_payload_bytes_replayed=2*payload_bytes,
        actual_prepared_roots_reused_without_host_reset=reused_roots,
        exact_seeded_inventory_replayed=True,complete_attempt_and_return_journal_replayed=True,
        all_readonly_roots_preserved=True,workspace_terminal_bytes_compared=True,native_calls_added=0)

def prepare_only(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    seed=bytes(range(32));rows=campaign(seed);source=native.SOURCE.read_bytes()
    binding=native.source_binding();counts={};entries={'prepare':0,'validate':0};results={}
    for case in rows:
        code,after,info=prediction(case['entry'],case['before'],case['lengths'],case['fixture'])
        assert after[0]==case['before'][0]
        if case['entry']=='validate':assert after[1]==case['before'][1]
        counts[case['kind']]=counts.get(case['kind'],0)+1;entries[case['entry']]+=1
        results[str(code)]=results.get(str(code),0)+1
    assert counts==dict(original=3253,**{'original-witness':32,'compiled-control':32,'controlled-provider':19})
    for control in CONTROL_ROWS:
        changed=changed_source(source,control)
        assert changed!=source and changed.startswith(source.split(b'\n',1)[0])
    sources=native.provider_sources()
    for fixture in provider_fixtures():
        changed=provider_fixture_source(fixture)
        assert changed!=sources[fixture['role']]
        assert changed.startswith(sources[fixture['role']].split(b'\n',1)[0])
    (output/'seed.bin').write_bytes(seed)
    native.write_json(output/'case-inventory.json',inventory_from_cases(rows))
    report=dict(schema='heptakernel.disk-init-exec-image-plan-prepared.v1',status='PREPARED',
        source_binding=binding,planned_owner_entries=3336,planned_kinds=counts,planned_entries=entries,
        planned_caller_controls=32,planned_controlled_provider_graphs=19,
        expected_model_results=results,all_declared_extents_fully_allocated=True,
        native_owner_calls=0,compiler_executions=0,guest_executions=0,actual_image_replacements=0,
        runtime_qualified=False,host_qualified=False,source_control_compilation_qualified=False,
        preparation_is_not_native_execution=True,full_linux_acceptance='HOLD',
        seed=identity(output/'seed.bin'),case_inventory=identity(output/'case-inventory.json'))
    native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','planned_owner_entries','planned_kinds','planned_entries','native_owner_calls','host_qualified')}))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.prepare_only:
        assert args.native_report is None
        prepare_only(args.output);return
    assert args.native_report is not None,'complete host qualification requires --native-report'
    args.native_report=args.native_report.resolve();output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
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
        original_source=native.SOURCE.read_bytes();original_providers=native.provider_sources()
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        cases=campaign(seed);assert len(cases)==3336
        index={row['name']:row for row in inventory_from_cases(cases)}
        native.write_json(output/'case-inventory.json',list(index.values()))
        report['seed']=identity(output/'seed.bin');report['case_inventory']=identity(output/'case-inventory.json')
        original_library,original_functions,original_readback=load_library(built['shared_library']['path'])
        retained=[(original_library,original_readback)]
        trace=gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',compresslevel=6,mtime=0)
        retain_roots={reference[0] for case in cases for reference in case['reuse'].values()}
        roots_by_name={};count_by_kind={};entry_counts=dict(prepare=0,validate=0)
        stage_counts={name:0 for name in ('fd_plan','metadata','layout','pages')}
        original_shape_refusals=0;normal_results={};reused_roots=0
        def journal(row):
            with (output/'attempts.jsonl').open('a',encoding='utf-8') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n')
        def execute(case,functions):
            nonlocal original_shape_refusals,reused_roots
            wanted=index[case['name']]
            before,lengths=case['before'],case['lengths']
            sizes=(INPUT,PLAN) if case['entry']=='prepare' else (INPUT,PLAN,PLAN)
            assert len(before)==len(lengths)==len(sizes)
            assert all(len(raw)>=size and 0<=length<=len(raw)
                for raw,size,length in zip(before,sizes,lengths,strict=True))
            roots=[]
            for number,raw in enumerate(before):
                reference=case['reuse'].get(str(number))
                if reference is None:root=Root(raw)
                else:
                    root=roots_by_name[reference[0]][reference[1]]
                    # No host reset: validation consumes the preceding prepared allocation.
                    assert root.read()==raw
                    reused_roots+=1
                roots.append(root)
            assert tuple(root.read() for root in roots)==before
            addresses=[root.pointer for root in roots]
            ranges=sorted([C.addressof(root.owner),C.addressof(root.owner)+len(root.owner)] for root in roots)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            expected,bodies,info=prediction(case['entry'],before,lengths,case['fixture'])
            before_guarded=[root.owner.raw for root in roots]
            report['attempted_calls']+=1;journal(dict(wanted,stage='before_call',expected_result=expected))
            arguments=[value for root,length in zip(roots,lengths,strict=True) for value in (root.pointer,length)]
            actual=int(functions[case['entry']](*arguments));report['actual_calls']+=1
            after_guarded=[root.owner.raw for root in roots]
            journal(dict(wanted,stage='returned',actual=actual,after_guarded_sha256=list(map(sha,after_guarded))))
            trace.write((json.dumps(dict(wanted,actual=actual,expected_result=expected,model_path=info,
                normal_return=True,addresses=addresses,allocation_ranges=ranges,
                before_guarded_hex=[raw.hex() for raw in before_guarded],
                after_guarded_hex=[raw.hex() for raw in after_guarded]),sort_keys=True)+'\n').encode())
            trace.flush()
            after=tuple(root.read() for root in roots)
            equal=actual==expected and after==bodies
            assert equal is not wanted['expected_difference'],(case['name'],actual,expected,
                [sha(raw) for raw in after],[sha(raw) for raw in bodies])
            assert after[0]==before[0]
            if case['entry']=='validate':assert after[1]==before[1]
            if case['kind']!='compiled-control':
                if tuple(lengths)!=sizes:
                    assert after==before;original_shape_refusals+=1
                if case['kind']!='controlled-provider':
                    for stage in info['stages']:stage_counts[stage]+=1
                normal_results[str(actual)]=normal_results.get(str(actual),0)+1
            if case['name'] in retain_roots:roots_by_name[case['name']]=roots
            count_by_kind[case['kind']]=count_by_kind.get(case['kind'],0)+1
            entry_counts[case['entry']]+=1
            if report['actual_calls']%256==0:
                print(json.dumps(dict(stage='original-campaign',normal_returns=report['actual_calls'])),flush=True);save()
            return dict(actual=actual,expected_result=expected,difference_observed=not equal,
                full_owned_root_bytes_compared=sum(map(len,after)),guard_bytes_compared=len(roots)*2*GUARD,
                normal_return=True,all_readonly_roots_preserved=True,model_path=info)

        for case in cases:
            if case['kind'] in ('original','original-witness'):execute(case,original_functions)
        def linked_graph(directory,objects):
            assert set(objects)==set(native.ROLES)
            for role in native.ROLES:native.inspect_object(objects[role],role)
            admission=directory/'admission';admission.mkdir()
            paths=[Path(objects[role]['path']) for role in native.ROLES]
            hashes=[objects[role]['object_sha256'] for role in native.ROLES]
            graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),admission,
                paths,exported=native.EXPORT,expected_object_sha256=hashes)
            gate=graph['prelink']
            assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(7,16,10,24,0)
            assert gate['admitted_object_sha256']==hashes
            assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
            assert gate['linux_memfd_seals']==15
            return dict(graph=graph,objects=objects,object_order=list(native.ROLES),
                library=identity(graph['linked']['path']),
                whole_text_binding=native.text_bindings(objects,graph['linked']['path']),
                gate_files={name:identity(admission/name) for name in
                    ('bundle.bin','gate-output.bin','gate-workspace.bin')})
        case_by_name={case['name']:case for case in cases}
        for number,control in enumerate(CONTROL_ROWS):
            directory=output/f'caller-control-{number:02d}';directory.mkdir()
            source=changed_source(original_source,control)
            compiled=native.compile_source(directory,built['compilers']['disjoint']['path'],source,name='control')
            native.inspect_object(compiled,'caller')
            objects=dict(built['objects'],caller=compiled);linked=linked_graph(directory,objects)
            library,functions,reread=load_library(linked['library']['path']);retained.append((library,reread))
            observed=execute(case_by_name['control/'+control[0]],functions)
            assert observed['difference_observed'] is True
            report['controls'].append(dict(name=control[0],source_change=control,compiled=compiled,
                linked=linked,observation=observed,all_six_original_provider_objects_preserved=True,
                normal_return_only=True))
            print(json.dumps(dict(stage='caller-control',index=number,name=control[0],status='REJECTED_BY_ORACLE')),flush=True);save()
        for number,fixture in enumerate(provider_fixtures()):
            directory=output/f'provider-fixture-{number:02d}';directory.mkdir()
            source=provider_fixture_source(fixture);role=fixture['role']
            compiler_kind='disjoint' if role in ('fd_plan','pages') else 'views'
            compiled=native.compile_source(directory,built['compilers'][compiler_kind]['path'],source,name='provider-fixture')
            native.inspect_object(compiled,role)
            objects=dict(built['objects']);objects[role]=compiled;linked=linked_graph(directory,objects)
            library,functions,reread=load_library(linked['library']['path']);retained.append((library,reread))
            observed=execute(case_by_name['provider/'+fixture['name']],functions)
            assert observed['difference_observed'] is False
            report['provider_fixtures'].append(dict(name=fixture['name'],fixture=fixture,compiled=compiled,
                compiler_kind=compiler_kind,linked=linked,observation=observed,caller_is_original=True,
                only_named_provider_replaced=True,actual_live_image_effects=0,normal_return_only=True))
            print(json.dumps(dict(stage='provider-fixture',index=number,name=fixture['name'],status='OBSERVED')),flush=True);save()

        trace.close();trace=None
        replay=verify_saved(output)
        assert report['attempted_calls']==report['actual_calls']==len(cases)==3336
        assert replay['complete_records']==len(cases) and replay['kinds']==count_by_kind and replay['entries']==entry_counts
        assert replay['actual_prepared_roots_reused_without_host_reset']==reused_roots
        assert len(report['controls'])==len(CONTROL_ROWS)==32
        assert len(report['provider_fixtures'])==len(provider_fixtures())==19
        assert count_by_kind==dict(original=3253,**{'original-witness':32,'compiled-control':32,'controlled-provider':19})
        native.verify(built);assert identity(args.native_report)==report['native_report']
        for library,reread in retained:reread()
        for row in report['controls']+report['provider_fixtures']:
            compiled=row['compiled'];path=Path(compiled['path'])
            is_caller='source_change' in row
            expected=changed_source(original_source,row['source_change']) if is_caller else provider_fixture_source(row['fixture'])
            compiler_kind='disjoint' if is_caller else row['compiler_kind']
            assert path.with_suffix('.hepta').read_bytes()==expected
            assert compiled['source_sha256']==sha(expected)
            assert compiled['compiler_sha256']==built['compilers'][compiler_kind]['sha256']
            assert compiled['empty_PATH_identical_compiles']==2
            role='caller' if is_caller else row['fixture']['role']
            native.inspect_object(compiled,role)
            for generation in range(2):
                prefix='control' if is_caller else 'provider-fixture'
                assert path.with_name(f'{prefix}.compile-{generation}.stdout').read_bytes()==path.read_bytes()
                assert path.with_name(f'{prefix}.compile-{generation}.stderr').read_bytes()==b''
            objects=dict(built['objects']);objects[role]=compiled;linked=row['linked']
            assert linked['objects']==objects and linked['object_order']==list(native.ROLES)
            assert identity(linked['library']['path'])==linked['library']
            assert native.text_bindings(objects,linked['library']['path'])==linked['whole_text_binding']
            gate=linked['graph']['prelink']
            assert gate['admitted_object_sha256']==[objects[name]['object_sha256'] for name in native.ROLES]
            for filename,key in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
                artifact=linked['gate_files'][filename]
                assert identity(artifact['path'])==artifact and artifact['sha256']==gate[key]
        for row in tools.values():assert identity(row['path'])==row
        assert native.SOURCE.read_bytes()==original_source and native.provider_sources()==original_providers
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
        report.update(status='PASS',actual_owner_entry_calls=3336,entry_calls=entry_counts,
            original_graph_entry_calls=3285,original_campaign_calls=3253,original_control_witness_calls=32,
            compiled_caller_control_calls=32,controlled_provider_graph_calls=19,
            compiled_normal_return_source_variants=51,call_kinds=count_by_kind,
            original_provider_admitted_path_entries=stage_counts,
            original_shape_refusals=original_shape_refusals,normal_results=normal_results,categories=categories,
            combined_graph=dict(objects=7,records=16,relocations=10,object_capacity=24),
            complete_readback=replay,readback_adds_native_calls=False,
            full_declared_buffer_extents_allocated=True,all_readonly_live_bytes_preserved=True,
            complete_input_candidate_private_plan_and_workspace_compared=True,
            actual_prepared_roots_reused_without_host_reset=reused_roots,
            full_original_canonical_and_staged_fd_graphs_compared=True,
            original_provider_statuses_and_partial_private_effects_compared=True,
            snapshot_freshness_is_not_atomic_commit=True,
            early_validation_refusals_preserve_workspace=True,
            late_validation_refusals_may_rebuild_ready_workspace=True,
            shape_valid_prepare_refusal_clears_old_private_ready=True,
            host_observes_only_terminal_state=True,shape_payload_read_order_observed=False,
            actual_pathname_or_argv_envp_capture=False,actual_mapping_or_fd_publications=0,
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
        'original_provider_admitted_path_entries','compiled_caller_control_calls',
        'controlled_provider_graph_calls','guest_executions','runtime_qualified')},sort_keys=True))

if __name__=='__main__':main()
