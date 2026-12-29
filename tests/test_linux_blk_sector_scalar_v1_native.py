#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent copied byte/sector and endpoint units, no actual requests."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-sector-scalar-v1-source-lock.json';SRC=ROOT/'src/linux_blk_sector_scalar_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32,U64=(1<<32)-1,(1<<64)-1
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/lock.get('source_basenames',{}).get(p,Path(p).name)).read_bytes() for p in lock['upstream']};assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    lines=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in lines}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return ret
def oracle(b,raw,flags,label):
    code=b"""
#include <stdint.h>
typedef uint64_t u64;
struct bvec_iter {u64 bi_sector;unsigned int bi_size;};
struct bio {struct bvec_iter bi_iter;};
struct request {unsigned int __data_len;};
"""+raw+b"""
void original(u64 s,unsigned int n,u64 *out) {
    struct bio b={{s,n}};
    struct request rq={n};
    out[0]=bvec_iter_sectors(b.bi_iter);
    out[1]=bio_sectors(&b);
    out[2]=blk_rq_sectors(&rq);
    out[3]=bvec_iter_end_sector(b.bi_iter);
    out[4]=bio_end_sector(&b);
}
"""
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64)];f.restype=None;return f
def native(b,comp,src,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();lib=C.CDLL(str(so));f,g=lib.native_linux_blk_bytes_to_sectors_u32_v1,lib.native_linux_blk_sector_end_u64_v1;f.argtypes=[C.c_uint32];f.restype=C.c_uint32;g.argtypes=[C.c_uint64,C.c_uint32];g.restype=C.c_uint64;return f,g,obj
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);raw=validate(a.original,a.linux_git);cs=[oracle(b,raw,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        f,g,x=native(b,comp,src,'a');f2,g2,y=native(b,comp,src,'b');assert x.read_bytes()==y.read_bytes()
        rng=random.Random(0x5EC);sectors=sorted({0,1,2,(1<<23)-1,*[1<<i for i in range(23)],*[rng.randrange(1<<23) for _ in range(128)]})
        sizes=[q*512+r for q in sectors for r in range(512)];sizes.extend(rng.randrange(1<<32) for _ in range(16000));d=H.sha256();wraps=0;remainders=0
        for i,n in enumerate(sizes):
            q,r=divmod(n,512);s=(U64-rng.randrange(1<<23)) if i%2 else rng.randrange(1<<64);expected=((s+q)&U64);wraps+=s+q>U64;remainders+=bool(r)
            assert f(n)==f2(n)==q and g(s,n)==g2(s,n)==expected
            for c in cs:
                out=(C.c_uint64*5)();c(s,n,out);assert tuple(out)==(q,q,q,expected,expected)
            d.update(struct.pack('<4Q',s,n,q,expected))
        assert wraps and remainders
        old=b'shift:u32 = const() {"value":9}';assert src.count(old)==1;mf,mg,_=native(b,comp,src.replace(old,b'shift:u32 = const() {"value":8}'),'bad-unit');assert mf(512)!=1 and mg(U64,512)!=0
        old=b'result:u64 = int.add.wrap(sector,wide)';assert src.count(old)==1;mf,mg,_=native(b,comp,src.replace(old,b'result:u64 = int.sub.wrap(sector,wide)'),'bad-end');assert mf(512)==1 and mg(U64,512)!=0
        receipt={'status':'PASS','scope':'pure copied scalar byte-to-sector and endpoint unit only','comparison_rows':len(sizes),'actual_original_scalar_observations_per_profile':5*len(sizes),'u32_remainder_rows':remainders,'u64_endpoint_wrap_rows':wraps,'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':len(json.loads(LOCK.read_text())['upstream']),'native_cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'compiled_semantic_mutations_detected':2,'endpoint_mutation_unit_preserved':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
