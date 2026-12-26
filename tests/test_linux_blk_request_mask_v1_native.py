#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied request bit-mask and priority observation only."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-request-mask-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_request_mask_v1.hepta'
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
#include <limits.h>
typedef uint64_t u64;
_Static_assert(sizeof(int)==4 && sizeof(unsigned long)==8,"LP64 source profile");
struct bio {unsigned short bi_ioprio;};
struct request {unsigned char phys_gap_bit;struct bio *bio;};
"""+functions+b"""
void original(unsigned char bit,unsigned char present,unsigned short prio,u64 *out) {
  struct bio b={prio};struct request r={bit,present?&b:0};
  out[0]=req_phys_gap_mask(&r);out[1]=req_get_ioprio(&r);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint8,C.c_uint8,C.c_uint16,C.POINTER(C.c_uint64)];f.restype=None
    return f
def cref(f,row):
    out=(C.c_uint64*2)();f(*row,out);return tuple(out)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_request_mask_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=24,ol=16,skew=0):
    off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<3Q',*row)+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+16:]==oo[off+16:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<2Q',now[off:off+16])
def model(bit,present,prio):
    mask=0 if bit==0 else ((1<<64)-1)^((1<<(bit-1))-1)
    return mask,prio if present else 0
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    rows=[(bit,present,prio) for bit in range(31) for present in (0,1) for prio in (0,1,2,255,256,32767,32768,65534,65535)]
    rows.extend((prio%31,present,prio) for prio in range(65536) for present in (0,1))
    rng=random.Random(0x6A9);rows.extend((rng.randrange(31),rng.randrange(2),rng.randrange(65536)) for _ in range(12000))
    d=H.sha256();stats={'zero_mask':0,'sign_extended_mask':0,'no_associated_bio':0,'priority_high_bit':0,'bit_30':0}
    for idx,row in enumerate(rows):
        result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<5Q',*row,*result))
        bit,present,prio=row
        stats['zero_mask']+=result[0]==0;stats['sign_extended_mask']+=result[0]>U32
        stats['no_associated_bio']+=not present;stats['priority_high_bit']+=bool(result[1]&32768);stats['bit_30']+=bit==30
    assert all(stats.values()),stats
    base=(3,1,65535);shapes=0
    for row in (base,(0,0,0)):
        for il in (0,1,23,24,25,64):
            for ol in (0,1,15,16,17,64):
                if (il,ol)!=(24,16):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    undefined=[(bit,1,65535) for bit in range(31,256)]
    for idx,row in enumerate(undefined):assert call(f,row,skew=idx%8)==(ERR,None)
    invalid=[]
    for j,vs in ((0,(256,U32,(1<<64)-1)),(1,(2,255,(1<<64)-1)),(2,(65536,(1<<64)-1))):
        for v in vs:
            row=list(base);row[j]=v;invalid.append(tuple(row))
    for idx,row in enumerate(invalid):assert call(f,row,skew=idx%8)==(ERR,None)
    muts={
      'half_shift':(b'int.shr.checked(shift,eone)',b'int.shl.checked(shift,eone)',base),
      'mask_subtract':(b'int.sub.wrap(half,eone)',b'int.add.wrap(half,eone)',base),
      'mask_width':(b'const() {"value":18446744073709551615}',b'const() {"value":4294967295}',base),
      'presence_inverted':(b'compare.ne(ep,zero)',b'compare.eq(ep,zero)',base),
      'defined_boundary':(b'compare.le(index,limit)',b'compare.lt(index,limit)',(30,1,65535))}
    detected=[]
    for name,(old,new,row) in muts.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'copied request bit-mask and priority observation only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'domain_refusals':len(invalid),'undefined_shift_refusals':len(undefined),'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
