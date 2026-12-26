#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied BE word checksum only; no disk or partition access."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-amiga-checksum-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_amiga_checksum_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
MAX=(1<<64)-1
ERR=(1<<64)-22
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    f=lock['fixture'];data=(ROOT/f['path']).read_bytes();assert ident(data)=={k:v for k,v in f.items() if k!='path'}
    items={}
    for name,want in lock['upstream'].items():
        raw=(original/lock.get('source_basenames',{}).get(name,Path(name).name)).read_bytes()
        assert ident(raw)==want;items[name]=raw
    parts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i);parts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(parts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    code=b"""
#include <stdint.h>
#include <string.h>
typedef uint32_t u32,__be32;
typedef uint64_t u64;
_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"host byte order");
#define be32_to_cpu(x) __builtin_bswap32(x)
"""+functions+b"""
u64 original(const unsigned char *bytes,int count) {
  __be32 words[127];
  memcpy(words,bytes,(size_t)count*4);
  return checksum_block(words,count);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_int32];f.restype=C.c_uint64;return f
def cref(f,row):
    b=(C.c_ubyte*len(row)).from_buffer_copy(row);return f(b,len(row)//4)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_amiga_checksum_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
U32=(1<<32)-1
def call(f,row,il=None,ol=8,skew=0,count=None):
    off=24+skew
    inp=struct.pack('<Q',len(row)//4 if count is None else count)+row
    i=C.create_string_buffer(b'\x81'*off+inp+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,len(inp) if il is None else il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
def model(row):
    return sum(int.from_bytes(row[i:i+4],'big') for i in range(0,len(row),4))&U32
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    rng=random.Random(0xA61A)
    rows=[]
    for count in range(128):
        for w in (0,1,0x01020304,0x80000000,U32-1,U32):
            rows.append(w.to_bytes(4,'big')*count)
        rows.append(rng.randbytes(count*4))
    for bit in range(32):rows.append((1<<bit).to_bytes(4,'big'))
    rows.extend(rng.randbytes(rng.randrange(128)*4) for _ in range(12000))
    d=H.sha256();stats={'sum_wrap':0,'zero_result':0,'count_127':0,'count_zero':0,'endian_distinct':0}
    for idx,row in enumerate(rows):
        expected=model(row)
        assert all(cref(c,row)==expected for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,expected),row
        d.update(struct.pack('<Q',len(row))+row+struct.pack('<Q',expected))
        stats['sum_wrap']+=sum(int.from_bytes(row[i:i+4],'big') for i in range(0,len(row),4))>U32
        stats['zero_result']+=expected==0;stats['count_127']+=len(row)==508;stats['count_zero']+=len(row)==0
        stats['endian_distinct']+=expected!=(sum(int.from_bytes(row[i:i+4],'little') for i in range(0,len(row),4))&U32)
    assert all(stats.values()),stats
    shapes=0
    for row in (b'',bytes(508)):
        exact=8+len(row)
        for il in (0,1,7,exact,max(0,exact-1),exact+1,exact+4):
            for ol in (0,1,7,8,9,32):
                if (il,ol)!=(exact,8):
                    assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    invalid_counts=(128,129,1<<31,U32,1<<32,MAX)
    for count in invalid_counts:assert call(f,b'',count=count)==(ERR,None)
    for count in range(1,128):
        # Never run original C with a mismatched extent.
        assert call(f,bytes((count-1)*4),count=count)==(ERR,None)
        assert call(f,bytes((count+1)*4),count=count)==(ERR,None)
    base=bytes.fromhex('01020304ffffffff00000001')
    mutations={
      'byte_shift':(b'eight:u64 = const() {"value":8}\n  shifted:u64',b'eight:u64 = const() {"value":7}\n  shifted:u64',base),
      'sum':(b'int.add.wrap(sv,word)',b'bit.xor(sv,word)',base),
      'missing_wrap':(b'bit.and(sum,width)',b'bit.or(sum,width)',base),
      'count_limit':(b'compare.le(count,limit)',b'compare.lt(count,limit)',bytes(508)),
      'extent_equality':(b'compare.eq(need,actual)',b'compare.lt(need,actual)',base)}
    detected=[]
    for name,(old,new,row) in mutations.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'synthetic copied BE u32 word checksum only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'count_domain_refusals':len(invalid_counts),'extent_refusals':254,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
