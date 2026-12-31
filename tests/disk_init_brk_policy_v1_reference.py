#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-level model and literal inputs for ordinary policy/capture."""
from __future__ import annotations
import struct

MAX=(1<<64)-1
EINVAL,EBUSY,ENOEXEC,EIO,ESTALE=MAX-21,MAX-15,MAX-7,MAX-4,MAX-10
POLICY_MAGIC=int.from_bytes(b'HIAMMP01','little')
CAPTURE_MAGIC=3544408001328793928
STATE_MAGIC=3544415723411556680
START_DATA,START_BRK=0x40004000,0x40008000
POLICY_AT,PREPARE_AT=1280,1408
CONTEXT_BYTES=40960

def word(raw,at,width=8):
    return int.from_bytes(raw[at:at+width],'little')

def put(raw,at,value,width=8):
    result=bytearray(raw);result[at:at+width]=value.to_bytes(width,'little')
    return bytes(result)

def pack(values):
    return b''.join(v.to_bytes(8,'little') for v in values)

def accepted_image(filesz=19,*,code_filesz=256,entry=0x400000b0,total=None,osabi=0):
    size=4096+filesz if total is None else total
    assert 4096+filesz<=size<=65536 and filesz<=16384
    raw=bytearray((i*17+29)&255 for i in range(size))
    raw[:176]=bytes(176)
    raw[:16]=b'\x7fELF\x02\x01\x01'+bytes([osabi])+bytes(8)
    struct.pack_into('<HHIQQQIHHHHHH',raw,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',raw,64,1,5,0,0x40000000,0,code_filesz,4096,4096)
    struct.pack_into('<IIQQQQQQ',raw,120,1,6,4096,START_DATA,0,filesz,16384,4096)
    return bytes(raw)

def image_valid(raw):
    if len(raw)<176:return False
    if raw[:7]!=b'\x7fELF\x02\x01\x01' or raw[7] not in (0,3) or any(raw[8:16]):return False
    for at,width,value in ((16,2,2),(18,2,62),(20,4,1),(32,8,64),(52,2,64),(54,2,56),(56,2,2),
        (64,4,1),(68,4,5),(72,8,0),(80,8,0x40000000),(104,8,4096),
        (120,4,1),(124,4,6),(128,8,4096),(136,8,START_DATA),(160,8,16384)):
        if word(raw,at,width)!=value:return False
    code_filesz,data_filesz=word(raw,96),word(raw,152)
    if not (176<=code_filesz<=4096 and code_filesz<=len(raw)):return False
    if not (4096<=len(raw) and data_filesz<=16384 and data_filesz<=len(raw)-4096):return False
    if not 0x40000000<=word(raw,24)<0x40000000+code_filesz:return False
    for offset,virtual,at in ((0,0x40000000,112),(4096,START_DATA,168)):
        alignment=word(raw,at)
        if alignment>1 and (alignment&(alignment-1) or virtual%alignment!=offset%alignment):return False
    return True

def boot_expected(before,lengths):
    image,policy=before
    if not (176<=lengths[0]<=65536 and lengths[1]==128):return EINVAL,tuple(before)
    assert len(image)==lengths[0] and len(policy)==128
    if any(policy):return EBUSY,tuple(before)
    if not image_valid(image):return ENOEXEC,tuple(before)
    start_data,filesz,memsz=word(image,136),word(image,152),word(image,160)
    result=pack((POLICY_MAGIC,1,1,1,1,MAX,start_data+memsz,start_data+filesz,
                 start_data,len(image),filesz,memsz,4096,word(image,24),0,0))
    return 0,(image,result)

def state_valid(state):
    if len(state)!=64:return False
    magic,version,epoch,minimum,current,ceiling,begin,end=struct.unpack('<8Q',state)
    return (magic==STATE_MAGIC and version==1 and epoch!=0 and
        begin%4096==end%4096==0 and begin>=4096 and begin<end<=140737488351232 and
        end-begin<=262144 and begin<=minimum<=current<=ceiling<=end)

def policy_valid(policy):
    if len(policy)!=128:return False
    values=struct.unpack('<16Q',policy)
    fixed={0:POLICY_MAGIC,1:1,2:1,3:1,4:1,5:MAX,6:START_BRK,
           8:START_DATA,11:16384,12:4096,14:0,15:0}
    if any(values[index]!=value for index,value in fixed.items()):return False
    return (4096<=values[9]<=65536 and values[10]<=16384 and values[10]<=values[9]-4096 and
        values[7]==START_DATA+values[10] and 0x40000000<=values[13]<0x40001000)

def capture_expected(before,lengths):
    context=before[0]
    if tuple(lengths)!=(CONTEXT_BYTES,):return EINVAL,tuple(before)
    assert len(context)==CONTEXT_BYTES
    if word(context,384)!=0 or word(context,392)!=12:return EINVAL,tuple(before)
    policy=context[POLICY_AT:POLICY_AT+128];state=context[752:816]
    if not policy_valid(policy) or not state_valid(state):return EIO,tuple(before)
    if word(state,24)!=word(policy,48):return ESTALE,tuple(before)
    pid,inc,generation,limit,start_brk,end_data,start_data=(word(policy,at) for at in (16,24,32,40,48,56,64))
    prepared=pack((CAPTURE_MAGIC,1,pid,inc,generation,pid,inc,generation,
                   limit,start_brk,end_data,start_data))+state+pack((word(context,400),))
    assert len(prepared)==168
    result=context[:PREPARE_AT]+prepared+context[PREPARE_AT+168:]
    return 0,(result,)

def expected(kind,before,lengths):
    return (boot_expected if kind=='boot' else capture_expected)(before,lengths)

def context_seed(*,filesz=19,epoch=1,current=START_BRK,requested=START_BRK+17,policy=None):
    context=bytes((i*37+11)&255 for i in range(CONTEXT_BYTES))
    image=accepted_image(filesz)
    if policy is None:policy=boot_expected((image,bytes(128)),(len(image),128))[1][1]
    state=pack((STATE_MAGIC,1,epoch,START_BRK,current,START_BRK+262144,START_BRK,START_BRK+262144))
    context=context[:752]+state+context[816:]
    context=context[:POLICY_AT]+policy+context[POLICY_AT+128:]
    for at,value in ((384,0),(392,12),(400,requested),(408,0x1111222233334444)):
        context=put(context,at,value)
    return context

def boot_cases():
    image=accepted_image();empty=bytes(128)
    rows=[]
    def add(name,img=image,policy=empty,lengths=None):
        rows.append(dict(id=name,before=(img,policy),lengths=(len(img),len(policy)) if lengths is None else tuple(lengths)))
    add('boot-basic')
    for filesz in (0,1,7,8,4095,4096,16383,16384):
        add(f'data-filesz-{filesz}',accepted_image(filesz))
    add('code-minimum',accepted_image(code_filesz=176,entry=0x400000af))
    add('code-final-file-byte',accepted_image(code_filesz=4096,entry=0x40000fff))
    add('linux-osabi',accepted_image(osabi=3))
    add('maximum-image',accepted_image(total=65536))
    for at in range(176):
        raw=bytearray(image);raw[at]^=1;add(f'header-byte-{at}',bytes(raw))
    for at,width,values in ((24,8,(0,0x40000100,MAX)),(32,8,(0,72,MAX)),(54,2,(0,55,65535)),
        (56,2,(0,1,3,65535)),(96,8,(0,175,4097,MAX)),(152,8,(0,16384,16385,MAX)),
        (160,8,(0,4096,16383,MAX)),(112,8,(0,1,3,8192,1<<63)),(168,8,(0,1,3,8192,MAX))):
        for value in values:add(f'header-word-{at}-{value}',put(image,at,value,width))
    for length in (176,255,4095,len(image)-1):
        add(f'truncated-{length}',image[:length])
    for at in range(128):
        for value in (1,128):
            dirty=bytearray(128);dirty[at]=value;add(f'dirty-{at}-{value}',policy=bytes(dirty))
    initialized=boot_expected((image,empty),(len(image),128))[1][1]
    add('already-initialized',policy=initialized)
    add('dirty-precedes-invalid-image',img=put(image,0,0,1),policy=bytes([1])*128)
    for length in (0,1,175,65537,(1<<32)+len(image),(1<<63)+len(image),MAX):
        add(f'image-shape-{length}',lengths=(length,128))
    for length in (0,1,127,129,(1<<32)+128,(1<<63)+128,MAX):
        add(f'policy-shape-{length}',lengths=(len(image),length))
    assert len({r['id'] for r in rows})==len(rows)
    return rows

def capture_cases():
    context=context_seed();rows=[]
    def add(name,raw=context,length=CONTEXT_BYTES):
        rows.append(dict(id=name,before=(raw,),lengths=(length,)))
    add('capture-basic')
    for value in (0,1,4095,START_BRK-1,START_BRK,START_BRK+1,START_BRK+262144,1<<32,1<<63,MAX):
        add(f'requested-{value}',put(context,400,value))
    for value in (1,MAX):
        add(f'phase-{value}',put(context,384,value))
    for value in (0,9,13,MAX):
        add(f'nr-{value}',put(context,392,value))
    for offset in range(408,448,8):
        add(f'ignored-arg-{offset}',put(context,offset,MAX))
    for at in range(128):
        raw=bytearray(context);raw[POLICY_AT+at]^=1;add(f'policy-byte-{at}',bytes(raw))
    for at in range(64):
        raw=bytearray(context);raw[752+at]^=1;add(f'state-byte-{at}',bytes(raw))
    for at,values in ((16,(0,2,MAX)),(24,(0,2,MAX)),(32,(0,2,MAX)),(40,(0,65536,MAX-1)),
                      (72,(0,4095,65537,MAX)),(80,(16385,MAX)),(104,(0,0x40001000,MAX))):
        for value in values:add(f'policy-word-{at}-{value}',put(context,POLICY_AT+at,value))
    for value in (2,MAX):
        add(f'live-epoch-{value}',put(context,768,value))
    for current in (START_BRK+1,START_BRK+4095,START_BRK+262144):
        add(f'live-current-{current}',put(context,784,current))
    add('independent-state-ceiling',put(put(context,784,START_BRK+1),792,START_BRK+4096))
    add('start-brk-binding-mismatch',put(put(context,776,START_BRK+1),784,START_BRK+2))
    add('phase-precedes-policy',put(put(context,384,1),POLICY_AT,0))
    for filesz in (0,1,16384):add(f'captured-data-filesz-{filesz}',context_seed(filesz=filesz))
    for length in (0,1,40959,40961,(1<<32)+40960,(1<<63)+40960,MAX):
        add(f'context-shape-{length}',length=length)
    assert len({r['id'] for r in rows})==len(rows)
    return rows

def cases(kind):
    return boot_cases() if kind=='boot' else capture_cases()

def check_model():
    result={}
    for kind in ('boot','capture'):
        rows=cases(kind);counts={}
        for row in rows:
            status,after=expected(kind,row['before'],row['lengths'])
            counts[str(status)]=counts.get(str(status),0)+1
            if status:assert after==row['before']
            elif kind=='boot':
                assert after[0]==row['before'][0] and len(after[1])==128 and policy_valid(after[1])
                assert word(after[1],48)==START_BRK
                assert word(after[1],56)-word(after[1],64)==word(row['before'][0],152)
            else:
                before=row['before'][0];actual=after[0]
                assert actual[:PREPARE_AT]==before[:PREPARE_AT]
                assert actual[PREPARE_AT+168:]==before[PREPARE_AT+168:]
                assert actual[1504:1568]==before[752:816] and word(actual,1568)==word(before,400)
        result[kind]=dict(cases=len(rows),statuses=counts)
    return dict(status='MODEL_PASS',sections=result,native_compilations=0,target_calls=0,guest_executions=0)
