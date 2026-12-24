#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic copied PTE record predicate only; no disk or partition access."""
import argparse, ctypes as C, hashlib as H, json, random, struct, subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-gpt-entry-v1-source-lock.json'
SRC=ROOT/'src/linux_blk_gpt_entry_v1.hepta'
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
        raw=(original/lock['source_basenames'].get(name,Path(name).name)).read_bytes()
        assert ident(raw)==want;items[name]=raw
    parts=[]
    for name,start,end,include in lock['extraction_rules']:
        b=items[name];i=b.index(start.encode());j=b.index(end.encode(),i);parts.append(b[i:j+len(end.encode()) if include else j])
    assert b'\n\n'.join(parts)+b'\n'==data
    return data
def oracle(build,functions,flags,label):
    code=b"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t __u8;
typedef uint32_t u32;
typedef uint64_t u64,__le64;
typedef uint16_t __le16;
#define __aligned(x) __attribute__((aligned(x)))
#define __packed __attribute__((packed))
#define le64_to_cpu(x) (x)
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,"host endianness");
"""+functions+b"""
_Static_assert(sizeof(efi_guid_t)==16,"guid width");
_Static_assert(sizeof(gpt_entry)==128,"entry width");
_Static_assert(offsetof(gpt_entry,partition_type_guid)==0,"type offset");
_Static_assert(offsetof(gpt_entry,starting_lba)==32,"start offset");
_Static_assert(offsetof(gpt_entry,ending_lba)==40,"end offset");
int original(const unsigned char *bytes,u64 last) {
  gpt_entry pte;memcpy(&pte,bytes,sizeof(pte));return is_pte_valid(&pte,last);
}
"""
    src=build/(label+'.c');src.write_bytes(code);so=src.with_suffix('.so')
    run(['gcc','-Wall','-Wextra','-Werror','-Wno-packed-not-aligned',*flags,'-fPIC','-shared',src,'-o',so])
    f=C.CDLL(str(so)).original;f.argtypes=[C.c_void_p,C.c_uint64];f.restype=C.c_int;return f
def cref(f,row):
    last,record=row;b=C.create_string_buffer(record);return f(b,last)
def native(build,compiler,source,label):
    obj=build/(label+'.o');obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_gpt_entry_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f,obj
def call(f,row,il=136,ol=8,skew=0):
    last,record=row;off=24+skew
    i=C.create_string_buffer(b'\x81'*off+struct.pack('<Q',last)+record+b'\x61'*64)
    o=C.create_string_buffer(b'\xaa'*(off+128))
    oi,oo=bytes(i),bytes(o);rc=f(C.addressof(i)+off,il,C.addressof(o)+off,ol);now=bytes(o)
    assert bytes(i)==oi and now[:off]==oo[:off] and now[off+8:]==oo[off+8:]
    if rc:assert now==oo;return rc,None
    return rc,struct.unpack('<Q',now[off:off+8])[0]
def model(last,record):
    s,e=struct.unpack_from('<QQ',record,32)
    return int(any(record[:16]) and s<=last and e<=last)
def make(g,s,e,noise):
    return g+noise[:16]+struct.pack('<QQ',s,e)+noise[16:96]
def main():
    p=argparse.ArgumentParser()
    for key in ('compiler','build','original'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
    comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN
    source=SRC.read_bytes();f,obj=native(build,comp,source,'cold-a');g,obj2=native(build,comp,source,'cold-b')
    assert obj.read_bytes()==obj2.read_bytes()
    orig=validate(a.original)
    cs=[oracle(build,orig,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
    rng=random.Random(0x93A0);guids=[bytes(16),bytes([255])*16]+[(1<<bit).to_bytes(16,'little') for bit in range(128)]
    edge=(0,1,2,511,512,(1<<32)-1,1<<32,1<<63,MAX-1,MAX)
    rows=[]
    for guid in guids:
        for last in (0,1,512,1<<32,MAX):
            for s in edge:
                for e in edge:
                    rows.append((last,make(guid,s,e,rng.randbytes(96))))
    rows.extend((rng.randrange(1<<64),make(rng.randbytes(16),rng.randrange(1<<64),rng.randrange(1<<64),rng.randbytes(96))) for _ in range(12000))
    d=H.sha256();stats={'null_type':0,'valid':0,'valid_reversed_bounds':0,'valid_start_at_limit':0,'valid_end_at_limit':0,'valid_zero_bounds':0}
    for idx,row in enumerate(rows):
        last,r=row;result=model(*row)
        assert all(cref(c,row)==result for c in cs),row
        assert call(f,row,skew=idx%8)==call(g,row,skew=idx%8)==(0,result),row
        d.update(struct.pack('<Q',last)+r+struct.pack('<Q',result))
        s,e=struct.unpack_from('<QQ',r,32)
        stats['null_type']+=not any(r[:16]);stats['valid']+=result;stats['valid_reversed_bounds']+=bool(result and s>e)
        stats['valid_start_at_limit']+=bool(result and s==last);stats['valid_end_at_limit']+=bool(result and e==last);stats['valid_zero_bounds']+=bool(result and s==e==0)
    assert all(stats.values()),stats
    base=(10,make((1<<127).to_bytes(16,'little'),10,2,bytes(96)))
    shapes=0
    for row in (base,(0,bytes(128))):
        for il in (0,1,135,136,137,190):
            for ol in (0,1,7,8,9,64):
                if (il,ol)!=(136,8):assert call(f,row,il,ol,(il+ol)%8)==(ERR,None);shapes+=1
    mutations={
      'guid_high_ignored':(b'bit.or(guidlo,guidhi)',b'bit.and(guidlo,guidhi)',base),
      'strict_start':(b'compare.le(startlba,last)',b'compare.lt(startlba,last)',base),
      'strict_end':(b'compare.le(endlba,last)',b'compare.lt(endlba,last)',(10,make(bytes([1])+bytes(15),2,10,bytes(96)))),
      'wrong_order_requirement':(b'compare.le(startlba,last)',b'compare.le(startlba,endlba)',base),
      'bounds_or':(b'bool.and(startok,endok)',b'bool.or(startok,endok)',(3,make(bytes([1])+bytes(15),4,2,bytes(96))))}
    detected=[]
    for name,(old,new,row) in mutations.items():
        assert source.count(old)==1;mut,_=native(build,comp,source.replace(old,new),'mut-'+name)
        assert call(mut,row)!=(0,model(*row)),name;detected.append(name)
    receipt={'status':'PASS','scope':'synthetic copied GPT entry predicate only','comparison_rows':len(rows),**stats,
      'shape_refusals':shapes,'compiled_semantic_mutants_detected':detected,
      'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'source_sha256':sha(source),'native_object_sha256':sha(obj.read_bytes()),
      'compiler_sha256':PIN,'source_lock_sha256':sha(LOCK.read_bytes()),'upstream_full_sources_verified':True,'transcript_sha256':d.hexdigest(),
      'live_block_devices_accessed':0,'production_integration':False}
    (build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
