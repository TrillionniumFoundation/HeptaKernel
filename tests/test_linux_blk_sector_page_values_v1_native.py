#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied sector count to capped page number, no allocation or I/O."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-sector-page-values-v1-source-lock.json';SRC=ROOT/'src/linux_blk_sector_page_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32,U64=(1<<32)-1,(1<<64)-1;PROFILES=(12,14,16)
HEAD='295ae1c1adec44decc355b1ed949c70a980ae798';BLOB='cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61';PSHA='7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103';POBJ='2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f';SYM='native_linux_div64_u64_scalar_v1'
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
def oracle(b,raw,flags,label,profile):
    code=b"""
#include <stdint.h>
typedef uint64_t u64;
_Static_assert(sizeof(unsigned long)==8,"LP64");
#define BITS_PER_LONG 64
/* The original min uses one evaluation plus compile-time type checking.
 * Both operands here are side-effect-free sector_t copied values. */
#define __careful_cmp(op,x,y) __cmp(op,x,y)
"""+raw+b"""
unsigned int original(u64 n){return __blkdev_sectors_to_bio_pages(n);}
"""
    c=b/(str(profile)+label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_PAGE_SHIFT='+str(profile),*flags,'-fPIC','-shared',c,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint64];f.restype=C.c_uint32;return f
def native(b,comp,src,provider,label,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert run(['nm','-u',obj]).decode().split()==['U',SYM]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(SYM)==1;so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    f=C.CDLL(str(so)).native_linux_blk_sector_page_count_value_v1;f.argtypes=[C.c_uint64,C.c_uint32];f.restype=C.c_uint32;return f,obj
def model(n,p):
    d=2**(p-9)
    wide=(n+d-1)&U64
    return min(divmod(wide,d)[0],256)
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build','provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes();pr=a.provider.read_bytes();assert sha(pr)==PSHA and ident(pr)['git_blob_sha1']==BLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);raw=validate(a.original,a.linux_git);cs={p:[oracle(b,raw,fl,label,p) for fl,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))] for p in PROFILES}
        ps=[b/'provider-a.o',b/'provider-b.o']
        for q in ps:q.write_bytes(run([comp],input=pr,env={'PATH':''}));assert sha(q.read_bytes())==POBJ and not run(['nm','-u',q]).strip()
        f,x=native(b,comp,src,ps[0],'a');g,y=native(b,comp,src,ps[1],'b',True);assert x.read_bytes()==y.read_bytes()
        rng=random.Random(0x5ECB);d=H.sha256();stats={'valid_rows':0,'zero_results':0,'roundup_nonzero':0,'rounded_sum_wrap':0,'cap_selected':0,'near_wrap_zero':0,'exact_cap_threshold':0}
        for p in PROFILES:
            unit=2**(p-9);vals=[*range(0,unit*258+1),*[U64-j for j in range(unit*2+2)],*[rng.randrange(1<<64) for _ in range(16000)]]
            for n in vals:
                expected=model(n,p);assert f(n,p)==g(n,p)==expected and all(c(n)==expected for c in cs[p])
                q=((n+unit-1)&U64)//unit;stats['valid_rows']+=1;stats['zero_results']+=expected==0;stats['roundup_nonzero']+=bool(n%unit and n+unit-1<=U64);stats['rounded_sum_wrap']+=n+unit-1>U64;stats['near_wrap_zero']+=n!=0 and expected==0;stats['cap_selected']+=q>256;stats['exact_cap_threshold']+=n==unit*256
                d.update(struct.pack('<3Q',n,p,expected))
        assert all(stats.values())
        invalid=[*range(12),13,15,17,31,63,U32]
        for p in invalid:
            for n in (0,1,U64):assert f(n,p)==g(n,p)==U32
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert miss.returncode!=0 and SYM.encode() in miss.stderr
        needle=b'q:u64 = int.div.checked(n,d)';assert needle in pr;bad=b/'bad-provider.o';bad.write_bytes(run([comp],input=pr.replace(needle,b'q:u64 = int.add.wrap(n,d)',1),env={'PATH':''}));wrong,_=native(b,comp,src,bad,'wrong')
        assert wrong(1,12)!=model(1,12) and all(wrong(1,p)==U32 for p in invalid)
        muts=[(b'rounded:u64 = int.sub.wrap(sum,one)',b'rounded:u64 = int.sub.wrap(cs,one)',(1,12)),(b'max:u64 = const() {"value":256}',b'max:u64 = const() {"value":255}',(2048,12))]
        for i,(needle,replacement,w) in enumerate(muts):
            assert src.count(needle)==1;mut,_=native(b,comp,src.replace(needle,replacement),ps[0],'mut'+str(i));assert mut(*w)!=model(*w)
        wrongtype=src.replace(b'(u64,u64) -> (u64)',b'(u64,u64) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'only supplied scalar sector-to-capped-page arithmetic, not allocation',**stats,'page_shift_profiles':list(PROFILES),'invalid_profile_refusals_per_native':len(invalid)*3,'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':len(json.loads(LOCK.read_text())['upstream']),'provider_repository_commit':HEAD,'provider_git_blob':BLOB,'provider_source_sha256':PSHA,'provider_object_sha256':POBJ,'actual_objects':2,'caller_relocations':1,'direct_relocations':1,'original_profiles':['O0','O2','O2-UBSan'],'cold_objects_identical':True,'transcript_sha256':d.hexdigest(),'missing_provider_link_refused':True,'compiled_wrong_provider_detected':True,'invalid_profile_bypass':True,'compiled_caller_mutants_detected':len(muts),'typed_mismatch_refused':True,'actual_allocations':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
