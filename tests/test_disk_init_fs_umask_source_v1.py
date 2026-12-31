#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/model checks for real singleton bootstrap and the retained dispatcher seam.

No User-view or privileged subject is loaded here. The ordinary initializer has
a separate native campaign; the complete route requires the real guest image.
"""
from __future__ import annotations
import argparse, hashlib, json, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('assertions required')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import author_disk_init_fs_umask_boot_v1 as boot
import author_disk_init_umask_frame_v1 as route
import test_fs_umask_frame_v1 as frame

U64 = (1 << 64) - 1
SIZES = (160, 4096, 122880)
SAVED_RAW_OFFSETS = (112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144)
sha = lambda raw: hashlib.sha256(raw).hexdigest()
word = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
def put(raw, at, value):
    result = bytearray(raw); struct.pack_into('<Q', result, at, value); return bytes(result)

def boot_reference(owner, adapter, lengths=(64,112)):
    before = (bytes(owner), bytes(adapter))
    if tuple(lengths) != (64,112): return U64-21, before
    if tuple(map(len, before)) != (64,112): raise ValueError('complete initializer roots required')
    if any(before[0]) or any(before[1]): return U64-15, before
    return 0, (struct.pack('<8Q', int.from_bytes(b'HIAUMK01','little'),1,1,1,1,18,0,0),
               struct.pack('<14Q',1,1,1,1,*([0]*10)))

def seed(*, mask=18, revision=1, requested=63, number=95, cached_revision=None):
    raw = put(frame.initial()[0],72,requested); raw=put(raw,112,number)
    user = bytes((i*7+3)%256 for i in range(4096))
    context = bytearray((i*11+19)%256 for i in range(122880))
    context[79280:79312] = bytes(32)
    status, (owner, adapter) = boot_reference(bytes(64),bytes(112)); assert status==0
    owner=put(put(owner,32,revision),40,mask)
    adapter=put(adapter,24,revision if cached_revision is None else cached_revision)
    context[119040:119104]=owner;context[119104:119216]=adapter
    return raw,user,bytes(context)

def route_reference(raw,user,context,lengths=SIZES):
    before = tuple(bytes(x) for x in (raw,user,context))
    def result(status, roots=before, **extra):
        return dict(status=status, after=roots, delegated=False, frame_calls=0, **extra)
    if tuple(lengths)!=SIZES:return result(1)
    if tuple(map(len,before))!=SIZES:raise ValueError('complete route model roots required')
    if word(raw,112)&0xffffffff !=95:
        return dict(status=None,after=before,delegated=True,frame_calls=0)
    if any(context[79280:79312]):return result(17)
    owner=context[119040:119104];adapter=context[119104:119216]
    expected=(int.from_bytes(b'HIAUMK01','little'),1,1,1)
    if tuple(word(owner,8*i)for i in range(4))!=expected or word(owner,32)==0 or word(owner,40)>511:
        return result(1)
    if tuple(word(adapter,8*i)for i in range(3))!=(1,1,1):return result(1)
    output=bytearray(context);output[79264:79280]=bytes(16)
    ip,sp,flags=word(raw,120),word(raw,144),word(raw,136)
    good=(word(raw,128)==67 and word(raw,152)==59 and 4096<=ip<1<<47 and 4096<=sp<1<<47
          and flags&514==514 and flags&~2428887==0 and word(raw,96)==ip and word(raw,32)==flags)
    if not good:return result(1,(raw,user,bytes(output)))
    saved=struct.pack('<16Q',*(word(raw,at)for at in SAVED_RAW_OFFSETS))
    output[79136:79264]=saved;output[79312:79448]=saved+bytes(8)
    adapter=put(adapter,24,word(owner,32))
    private,(after_raw,after_owner,after_adapter)=frame.reference(raw,owner,adapter)
    output[119040:119104]=after_owner;output[119104:119216]=after_adapter
    return dict(status=0 if private==0 else 1,after=(after_raw,user,bytes(output)),delegated=False,
                frame_calls=1,private_status=private)

def assert_footprint(before, result):
    after=result['after'];assert after[1]==before[1]
    assert after[0][:112]==before[0][:112] and after[0][120:]==before[0][120:]
    allowed=((79136,79280),(79312,79448),(119040,119216))
    start=0
    for low,high in allowed:
        assert after[2][start:low]==before[2][start:low]
        start=high
    assert after[2][start:]==before[2][start:]
    assert after[2][119040:119072]==before[2][119040:119072]
    assert after[2][119088:119104]==before[2][119088:119104]
    assert after[2][119104:119128]==before[2][119104:119128]
    if result['status']!=0:assert after[0]==before[0]

def campaign():
    sources={}
    for author in (boot,route):
        generated=author.generated(ROOT)
        for relative,expected in zip((author.SOURCE,author.ABI),generated):
            actual=(ROOT/relative).read_bytes();assert actual==expected
            sources[str(relative)]=sha(actual)
    initializer_cases=route_cases=delegated_edges=0
    status,initial=boot_reference(bytes(64),bytes(112));assert status==0
    assert word(initial[0],40)==18 and word(initial[0],32)==word(initial[1],24)==1
    assert boot_reference(*initial)==(U64-15,initial);initializer_cases+=2
    for which,size in enumerate((64,112)):
        for at in range(size):
            for value in (1,255):
                roots=[bytes(64),bytes(112)];changed=bytearray(roots[which]);changed[at]=value;roots[which]=bytes(changed)
                assert boot_reference(*roots)==(U64-15,tuple(roots));initializer_cases+=1
        for length in (0,1,size-1,size+1,(1<<32)+size,1<<63,U64):
            lengths=[64,112];lengths[which]=length
            assert boot_reference(b'',b'',lengths)==(U64-21,(b'',b''));initializer_cases+=1
    masks=(0,1,18,63,511,512,65535,0x7fffffff,0x80000000,0xffffffff,1<<32,(1<<32)+7,1<<63,U64)
    for old in (0,18,63,511):
        for requested in masks:
            for revision in (1,U64):
                roots=seed(mask=old,revision=revision,requested=requested);result=route_reference(*roots)
                normalized=requested&511;refused=revision==U64 and normalized!=old
                assert result['status']==(1 if refused else 0) and result['frame_calls']==1
                wanted_revision=revision+(not refused and normalized!=old)
                assert word(result['after'][2],119072)==wanted_revision
                assert word(result['after'][2],119080)==(old if refused else normalized)
                if not refused:assert word(result['after'][0],112)==old
                assert_footprint(roots,result);route_cases+=1
    for cached in (0,1,2,1<<32,U64):
        roots=seed(revision=19,cached_revision=cached);result=route_reference(*roots)
        assert result['status']==0 and word(result['after'][2],119128)==20
        assert_footprint(roots,result);route_cases+=1
    for number in (95,(1<<32)+95,(0xffffffff<<32)+95):
        roots=seed(number=number);result=route_reference(*roots)
        assert result['status']==0;assert_footprint(roots,result);route_cases+=1
    for number in (0,1,2,9,10,11,12,16,39,59,60,63,94,96,98,158,186,231,257,262,327,328,9999,U64):
        roots=seed(number=number);result=route_reference(*roots)
        assert result['delegated']and result['frame_calls']==0 and result['after']==roots
        delegated_edges+=1
    for at in (79280,79288,79296,79304):
        for value in (1,16,1<<32,1<<63,U64):
            roots=list(seed());roots[2]=put(roots[2],at,value);result=route_reference(*roots)
            assert result['status']==17 and result['frame_calls']==0 and result['after']==tuple(roots)
            route_cases+=1
    for at,bad in ((119040,0),(119048,0),(119056,2),(119064,2),(119072,0),(119080,512),
                   (119104,0),(119112,2),(119120,2)):
        roots=list(seed());roots[2]=put(roots[2],at,bad);result=route_reference(*roots)
        assert result['status']==1 and result['frame_calls']==0 and result['after']==tuple(roots);route_cases+=1
    for at,bad in ((128,0x33),(152,0x2b),(120,4095),(144,1<<47),(136,2),(96,0),(32,0)):
        roots=list(seed());roots[0]=put(roots[0],at,bad);result=route_reference(*roots)
        assert result['status']==1 and result['frame_calls']==0
        assert result['after'][2][119040:119216]==roots[2][119040:119216]
        assert_footprint(roots,result);route_cases+=1
    for which,size in enumerate(SIZES):
        for length in (0,1,size-1,size+1,(1<<32)+size,1<<63,U64):
            lengths=list(SIZES);lengths[which]=length;result=route_reference(b'',b'',b'',lengths)
            assert result['status']==1 and result['after']==(b'',b'',b'');route_cases+=1
    current=seed();old=18;revision=1
    for requested in (18,63,63,0,U64,7,(1<<32)+7,18):
        raw=put(put(current[0],112,95),72,requested);current=(raw,current[1],current[2])
        result=route_reference(*current);assert result['status']==0 and word(result['after'][0],112)==old
        new=requested&511;revision+=new!=old;old=new
        assert word(result['after'][2],119072)==word(result['after'][2],119128)==revision
        assert_footprint(current,result);current=result['after'];route_cases+=1
    # Initialize must never reset an owner after any successful exchange.
    owned=(current[2][119040:119104],current[2][119104:119216])
    assert boot_reference(*owned)==(U64-15,owned);initializer_cases+=1
    return dict(status='SOURCE_MODEL_PASS',initializer_cases=initializer_cases,route_cases=route_cases,
        delegation_edge_cases=delegated_edges,retained_sequence_cases=8,source_sha256=sources,
        native_subject_calls=0,privileged_calls=0,guest_executions=0,
        original_route_execution_claimed=False,full_linux_acceptance='HOLD')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path)
    args=p.parse_args();result=campaign()
    if args.output:
        args.output.mkdir(parents=True,exist_ok=False)
        (args.output/'report.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
