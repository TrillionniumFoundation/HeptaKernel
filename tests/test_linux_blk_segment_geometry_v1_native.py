#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied segment offset and alignment geometry only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-segment-geometry-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_segment_geometry_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32=(1<<32)-1
ERR=(1<<64)-22
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    f=lock['fixture'];data=(ROOT/f['path']).read_bytes();assert ident(data)=={k:v for k,v in f.items() if k!='path'}
    items={}
    for name,want in lock['upstream'].items():
        raw=(original/Path(name).name).read_bytes()
        assert ident(raw)==want;items[name]=raw
    parts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i);parts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(parts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    code=b"""
#include <stdint.h>
#include <stdbool.h>
typedef uint32_t blk_opf_t;
typedef uint64_t u64;
#define __force
struct queue_limits {unsigned int logical_block_size,zone_write_granularity;unsigned long virt_boundary_mask;};
struct bio {blk_opf_t bi_opf;};
struct bio_vec {unsigned int bv_offset,bv_len;};
"""+functions+b"""
void original(blk_opf_t opf,unsigned int lbs,unsigned int zwg,unsigned int prev,unsigned int len,unsigned int next,unsigned long mask,u64 *out) {
  struct queue_limits lim={lbs,zwg,mask};struct bio bio={opf};
  struct bio_vec p={prev,len},n={next,0};
  out[0]=bio_split_alignment(&bio,&lim);out[1]=bvec_seg_gap(&p,&n);
  out[2]=bvec_gap_to_prev(&lim,&p,next);
  if (out[2]!=__bvec_gap_to_prev(&lim,&p,next)) __builtin_trap();
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint32]*6+[C.c_uint64,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*3)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_segment_geometry_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=56,ol=24,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<7Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+24:]==oo[off+24:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<3Q',now[off:off+24])
def model(op,lbs,zwg,prev,length,next_offset,mask):
    gap=next_offset|((prev+length)&U32)
    return zwg if (op&1) and zwg else lbs,gap,int(bool(gap&mask))
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    ext=(0,1,2,511,512,513,4095,4096,1<<31,U32-1,U32)
    masks=(0,1,511,4095,U32,1<<32,1<<63,(1<<64)-1)
    rows=[(op,512,4096,p,l,n,m) for op in (0,1,2,3,0x80000000,0x80000001,U32) for p in ext for l in ext for n in (0,1,512,U32) for m in masks]
    rows.extend((op,512,0,U32,1,0,m) for op in range(256) for m in masks)
    rng=random.Random(0x5E6);rows.extend(tuple([rng.randrange(1<<32) for _ in range(6)]+[rng.randrange(1<<64)]) for _ in range(12000))
    d=H.sha256();stats={'previous_end_wrap':0,'high_mask_ignored':0,'write_granularity':0,'zero_granularity':0,'gap_detected':0}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<10Q',*row,*result))
        op,lbs,zwg,p,l,n,m=row
        stats['previous_end_wrap']+=p+l>U32
        stats['high_mask_ignored']+=m>U32 and (m&U32)==0 and bool(result[1])
        stats['write_granularity']+=bool(op&1 and zwg)
        stats['zero_granularity']+=zwg==0
        stats['gap_detected']+=result[2]
    assert all(stats.values()),stats
    base=(1,512,4096,U32,1,0,1<<32);shapes=0
    for row in (base,(U32,U32,U32,U32,U32,U32,(1<<64)-1)):
        for il in (0,1,55,56,57,80):
            for ol in (0,1,23,24,25,64):
                if (il,ol)!=(56,24):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid=[]
    for j in range(6):
        for v in (1<<32,(1<<64)-1):
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'wrong_direction':(b'compare.ne(writebit,zero)',b'compare.eq(writebit,zero)',base),
      'zero_granularity':(b'bool.and(w,z)',b'bool.or(w,z)',(1,512,0,0,0,0,0)),
      'missing_wrap':(b'bit.and(sum,width)',b'bit.or(sum,width)',base),
      'gap_bitwise_and':(b'bit.or(en,narrow)',b'bit.and(en,narrow)',(0,512,0,0,1,0,1)),
      'mask_or':(b'bit.and(gap,em)',b'bit.or(gap,em)',base)}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied segment offset wrap and alignment geometry only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
