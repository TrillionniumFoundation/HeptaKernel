#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned Linux copied I/O cost coefficients, scalar values only, no device access."""
import argparse
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import random
import struct
import subprocess as S

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'compatibility/native-linux-blk-iocoefs-values-v1-source-lock.json'
SRC = ROOT / 'src/linux_blk_iocoefs_values_v1.hepta'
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
    shift,vt,page,ienum,oenum,rest=functions.split(b'\n\n',5)
    code=b"""
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint32_t blk_opf_t;
#define __force
"""+shift+b"""
enum {
"""+vt+b"\n"+page+b"""
};
"""+ienum+b"\n"+oenum+b"""
struct ioc_params {u64 i_lcoefs[NR_I_LCOEFS],lcoefs[NR_LCOEFS];};
struct ioc {struct ioc_params params;};
struct request {blk_opf_t cmd_flags;unsigned short stats_sectors;};
"""+rest+b"""
void original(uint64_t rb,uint64_t rs,uint64_t rr,uint64_t wb,uint64_t ws,uint64_t wr,unsigned short stats,uint32_t op,uint64_t *out) {
    struct ioc ioc={{{rb,rs,rr,wb,ws,wr},{0}}};struct request req={op,stats};
    ioc_refresh_lcoefs(&ioc);
    for (int j=0;j<NR_LCOEFS;j++)out[j]=ioc.params.lcoefs[j];
    out[6]=calc_size_vtime_cost(&req,&ioc);
}
"""
    src=build/(opt+'.c');src.write_bytes(code)
    so=build/(opt+'.so')
    run(['gcc','-Wall','-Wextra','-Werror','-'+opt,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original
    f.argtypes=[C.c_uint64]*6+[C.c_uint16,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*7)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([str(compiler)],input=source,env={'PATH':''}))
    hdr=run(['readelf','-Wh',obj]).decode()
    assert 'REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr
    assert not run(['nm','-u',obj]).strip()
    so=build/(label+'.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_iocoefs_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def model(rb,rs,rr,wb,ws,wr,stats,opf):
    rounded=lambda n,d:((n+d-1)&U64)//d
    def coefficients(bps,seq,rand):
        if bps:
            pages=rounded(bps,4096)
            page=rounded(1<<37,pages) if pages else 1
        else:page=0
        return page,max(0,rounded(1<<37,seq)-page) if seq else 0,max(0,rounded(1<<37,rand)-page) if rand else 0
    r=coefficients(rb,rs,rr);w=coefficients(wb,ws,wr)
    return (*r,*w,((stats//8)*(r[0] if opf%256==0 else w[0] if opf%256==1 else 0))&U64)
def call(f,row,il=64,ol=56,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<8Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    orig_i,orig_o=bytes(i),bytes(o)
    rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol)
    now=bytes(o)
    assert bytes(i)==orig_i and now[:off]==orig_o[:off] and now[off+56:]==orig_o[off+56:]
    if rc:
        assert now==orig_o
        return rc,None
    return rc,struct.unpack('<7Q',now[off:off+56])
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--original',type=Path)
    args=p.parse_args();build=args.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=args.compiler.resolve();assert sha(comp.read_bytes())==PIN
    funcs=validate(args.original);cs=[oracle(build,funcs,opt) for opt in ('O0','O2')]
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');_,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    edge=[0,1,2,4095,4096,4097,65536,1<<31,U32,1<<32,1<<37,U64-4096,U64-4095,U64-1,U64]
    rows=[]
    for b in edge:
        for seq in edge:
            for rand in edge:
                for op in (0,1,9,0x80000001):
                    rows.append((b,seq,rand,rand,b,seq,65535,op))
    rng=random.Random(0xC0EF)
    for _ in range(12000):
        rows.append((*[rng.choice([0,rng.randrange(1<<64),rng.randrange(1<<40)]) for _ in range(6)],rng.randrange(1<<16),rng.randrange(1<<32)))
    d=H.sha256();fallback=0;zero_bps=0;non_rw=0
    disasm=run(['objdump','-d',obj]).decode()
    assert any('div ' in line for line in disasm.splitlines())
    for k,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=k%8)==(0,result),row
        d.update(struct.pack('<15Q',*row,*result))
        fallback+=int(any(v!=0 and ((v+4095)&U64)//4096==0 for v in (row[0],row[3])))
        zero_bps+=int(row[0]==0 or row[3]==0)
        non_rw+=int(row[7]%256 not in {0,1})
    assert all(v>0 for v in (fallback,zero_bps,non_rw))
    shapes=0
    for row in ((0,0,0,0,0,0,0,0),(U64,U64,U64,U64,U64,U64,65535,U32)):
        for il in (0,1,63,64,65,96):
            for ol in (0,1,55,56,57,64):
                if (il,ol)!=(64,56):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None)
                    shapes+=1
    invalid=[]
    for j,vals in ((6,(1<<16,U64)),(7,(1<<32,U64))):
        for v in vals:
            r=[0]*8;r[j]=v;invalid.append(tuple(r))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
        'page_size':(b'page_size:u64 = const() {"value":4096}',b'page_size:u64 = const() {"value":512}',(4096,1,1,0,0,0,8,0)),
        'fallback':(b'one:u64 = const() {"value":1}\n  ret(one)',b'one:u64 = const() {"value":0}\n  ret(one)',(U64,0,0,0,0,0,8,0)),
        'io_page_subtract':(b'diff:u64 = int.sub.wrap(sv,sp)',b'diff:u64 = int.add.wrap(sv,sp)',(8192,1,1,0,0,0,8,0)),
        'stats_shift':(b'shift:u64 = const() {"value":3}',b'shift:u64 = const() {"value":2}',(4096,0,0,0,0,0,8,0)),
        'size_cost_product':(b'product:u64 = int.mul.wrap(mp,mc)',b'product:u64 = int.add.wrap(mp,mc)',(4096,0,0,0,0,0,8,0))}
    detected=[]
    for label,(old,new,row) in muts.items():
        assert source.count(old)==1
        mut,_=native(build,comp,source.replace(old,new),'mut-'+label)
        assert call(mut,row)!=(0,model(*row)),label
        detected.append(label)
    receipt={'status':'PASS','scope':'pure LP64 copied cost coefficients and size calculation',
       'comparison_rows':len(rows),'bps_pages_wrap_to_zero_fallback_rows':fallback,'zero_bps_rows':zero_bps,'non_read_write_zero_cost_rows':non_rw,'actual_unsigned_machine_div':True,
       'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
       'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
       'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),
       'upstream_full_sources_verified':bool(args.original),'transcript_sha256':d.hexdigest(),
       'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
