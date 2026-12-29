#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied block status names, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-status-names-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_status_names_v1.hepta'
PIN = 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
ERR = (1<<64)-22
U32 = (1<<32)-1
U64 = (1<<64)-1
def sha(data): return H.sha256(data).hexdigest()
def ident(data):
    return {'bytes':len(data),'sha256':sha(data),'git_blob_sha1':H.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()}
def run(cmd,**kw): return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text())
    assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    fixture=ROOT/lock['fixture']['path'];data=fixture.read_bytes()
    assert ident(data)=={k:v for k,v in lock['fixture'].items() if k!='path'}
    if original:
        items={}
        for name,want in lock['upstream'].items():
            raw=(original/Path(name).name).read_bytes()
            assert ident(raw)==want
            items[name]=raw
        extracts=[]
        for f,sig,term,include in lock['extraction_rules']:
            raw=items[f];start=raw.index(sig.encode());end=raw.index(term.encode(),start)
            if include:end+=len(term.encode())
            extracts.append(raw[start:end])
        assert b'\n\n'.join(extracts)+b'\n'==data
    return data
def oracle(build,functions,opt):
    code=b"""
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint8_t blk_status_t;
#define __force
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define WARN_ON_ONCE(x) (!!(x))
#define __stringify(x) #x
"""+functions+b"""
void original(uint8_t status,const char *tag,unsigned char *out) {
    const char *name=blk_status_to_str(status),*tagname=blk_status_to_tag(status);
    uint64_t row[4]={name!=0,name?strlen(name):0,strlen(tagname),tag_to_blk_status(tag)};
    memset(out,0,96);memcpy(out,row,32);
    if (name)memcpy(out+32,name,row[1]);
    memcpy(out+64,tagname,row[2]);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-sign-compare','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint8,C.c_char_p,C.c_void_p];f.restype=None
    return f
def cref(f,s,tag):
    out=C.create_string_buffer(96);f(s,tag,out);return bytes(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_status_names_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
TABLE=[
 (b'',b'OK'),(b'operation not supported',b'NOTSUPP'),(b'timeout',b'TIMEOUT'),
 (b'critical space allocation',b'NOSPC'),(b'recoverable transport',b'TRANSPORT'),
 (b'critical target',b'TARGET'),(b'reservation conflict',b'RESV_CONFLICT'),(b'critical medium',b'MEDIUM'),
 (b'protection',b'PROTECTION'),(b'kernel resource',b'RESOURCE'),(b'I/O',b'IOERR'),
 (b'dm internal retry',b'DM_REQUEUE'),(b'nonblocking retry',b'AGAIN'),(b'device resource',b'DEV_RESOURCE'),
 (b'open zones exceeded',b'ZONE_OPEN_RESOURCE'),(b'active zones exceeded',b'ZONE_ACTIVE_RESOURCE'),
 (b'device offline',b'OFFLINE'),(b'duration limit exceeded',b'DURATION_LIMIT'),(None,b'<null>'),(b'invalid',b'INVAL')]
TAGS={t:i for i,(n,t) in enumerate(TABLE) if n is not None}
def model(s,tag):
    name,tagname=TABLE[s] if s<len(TABLE) else (b'<null>',b'<null>')
    data=struct.pack('<4Q',int(name is not None),len(name or b''),len(tagname),TAGS.get(tag,0))
    return data+(name or b'').ljust(32,b'\0')+tagname.ljust(32,b'\0')
def call(f,s,tag,il=48,ol=96,skew=0,length=None,payload=None):
    off=24+skew
    tagbytes=tag.ljust(32,b'\0') if payload is None else payload
    assert len(tagbytes)==32
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<2Q',s,len(tag) if length is None else length)+tagbytes+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+160))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+96:]==orig_o[off+96:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,now[off:off+96]
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    tags=set(TAGS)|{b'',b'<null>',b'UNKNOWN',b'\xff',b'A'*31,b'OK '}
    for name in TAGS:
        tags.add(name[:-1]);tags.add(name+b'X');tags.add(name.lower())
        for j in range(len(name)):
            tags.add(name[:j]+bytes([127 if name[j]!=127 else 1])+name[j+1:])
    rows=[(s,t) for s in range(256) for t in sorted(tags)]
    rng=random.Random(0xB10A)
    for _ in range(5000):
        rows.append((rng.randrange(256),bytes(rng.randrange(1,256) for _ in range(rng.randrange(32)))))
    d=H.sha256();hole=0;unknown=0;unmapped=0
    for k,(s0,t) in enumerate(rows):
        expected=model(s0,t)
        assert all(cref(c,s0,t)==expected for c in cs),(s0,t)
        assert call(f,s0,t,skew=k%8)==(0,expected),(s0,t)
        d.update(struct.pack('<2Q',s0,len(t))+t+expected)
        hole+=int(s0==18);unknown+=int(s0>19);unmapped+=int(t not in TAGS)
    assert all(v>0 for v in (hole,unknown,unmapped))
    assert call(f,18,b'OK')==(0,model(18,b'OK'))
    assert call(f,0,b'OK')==(0,model(0,b'OK'))
    shapes=0
    for s0,t in ((0,b''),(255,b'RESOURCE')):
        for il in (0,1,47,48,49,64):
            for ol in (0,1,95,96,97,112):
                if (il,ol)!=(48,96):
                    assert call(f,s0,t,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=0
    for status,length,payload in [(256,0,bytes(32)),(U64,0,bytes(32)),(0,32,b'A'*32),(0,U64,bytes(32)),(0,2,b'A\0'+bytes(30)),(0,1,b'AB'+bytes(30)),(0,0,b'X'+bytes(31))]:
        assert call(f,status,b'',length=length,payload=payload)==(ERR,None)
        invalid+=1
    muts={
        'hole_presence':(b'k18_0:u64 = const() {"value":0}',b'k18_0:u64 = const() {"value":1}',(18,b'OK')),
        'name_padding':(b'k0_3:u64 = const() {"value":0}',b'k0_3:u64 = const() {"value":1}',(0,b'')),
        'fallback_tag_length':(b'k20_2:u64 = const() {"value":6}',b'k20_2:u64 = const() {"value":5}',(255,b'')),
        'reverse_fallback':(b'block fallback()\n  z:u64 = const() {"value":0}',b'block fallback()\n  z:u64 = const() {"value":10}',(0,b'UNKNOWN')),
        'wrong_tag_index':(b'result_value1:u64 = const() {"value":1}',b'result_value1:u64 = const() {"value":2}',(0,b'NOTSUPP'))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,*row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 block status name/tag and reverse copied string values',
       'comparison_rows':len(rows),'sparse_slot_18_rows':hole,'out_of_table_status_rows':unknown,'unmapped_tag_rows':unmapped,
       'shape_refusals':shapes,'domain_refusals':invalid,'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
