#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Abstract copied numeric endpoints, independent of all actual resources."""
import argparse,ctypes as C,hashlib as H,itertools,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'src/linux_range_values_v1.hepta';LOCK=ROOT/'compatibility/native-linux-range-values-v1-source-lock.json'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1
SYMS=('native_linux_range_len_value_v1','native_linux_range_contains_value_v1','native_linux_range_overlaps_value_v1')
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    j=json.loads(LOCK.read_text());p='include/linux/range.h';raw=(original/'range.h').read_bytes();assert ident(raw)==j['upstream'][p] and j['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    assert run(['git','-C',git,'ls-tree',j['linux_commit'],'--',p]).decode().split()[2]==ident(raw)['git_blob_sha1']
    parts=[]
    for path,start,end,inc in j['extraction_rules']:
        assert path==p;i=raw.index(start.encode());k=raw.index(end.encode(),i)+(len(end.encode()) if inc else 0);parts.append(raw[i:k])
    f=j['fixture'];actual=(ROOT/f['path']).read_bytes();assert actual==b'\n\n'.join(parts)+b'\n' and ident(actual)=={k:v for k,v in f.items() if k!='path'}
    return actual
def bind(lib,names):
    fs=[]
    for i,n in enumerate(names):
        f=getattr(lib,n);f.argtypes=[C.c_uint64]*(2 if i==0 else 4);f.restype=C.c_uint64 if i==0 else C.c_uint8;fs.append(f)
    return fs
def oracle(b,raw,flags,label):
    c=b/(label+'.c');c.write_bytes(b'#include <stdint.h>\n#include <stdbool.h>\ntypedef uint64_t u64;\n_Static_assert(sizeof(u64)==8,"u64");\n'+raw+b'\nu64 len(u64 a,u64 b){struct range x={a,b};return range_len(&x);}\nuint8_t contains(u64 a,u64 b,u64 c,u64 d){struct range x={a,b},y={c,d};return range_contains(&x,&y);}\nuint8_t overlaps(u64 a,u64 b,u64 c,u64 d){struct range x={a,b},y={c,d};return range_overlaps(&x,&y);}\n')
    so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);return bind(C.CDLL(str(so)),('len','contains','overlaps'))
def native(b,comp,src,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip() and {l.split()[-1] for l in run(['nm','-g','--defined-only',obj]).decode().splitlines()}==set(SYMS)
    assert 'R_X86_64_PLT32' not in run(['readelf','-Wr',obj]).decode()
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    return bind(C.CDLL(str(so)),SYMS),obj
def model(a,b,c,d):
    # Deliberately preserve original modular arithmetic even for reversed endpoints.
    return (b-a+1)&U64,int(a<=c and d<=b),int(a<=d and c<=b)
def call(fs,row):return fs[0](*row[:2]),fs[1](*row),fs[2](*row)
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build'):p.add_argument('--'+k,required=True,type=Path)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes();original=validate(a.original,a.linux_git)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);f,x=native(b,comp,src,'cold_a');g,y=native(b,comp,src,'cold_b');assert x.read_bytes()==y.read_bytes() and x.with_suffix('.so').read_bytes()==y.with_suffix('.so').read_bytes()
        cs=[oracle(b,original,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        edge=(0,1,2,3,255,256,(1<<32)-1,1<<32,(1<<63)-1,1<<63,U64-2,U64-1,U64)
        rng=random.Random(0xA915);rows=itertools.chain(itertools.product(range(16),repeat=4),itertools.product(edge,repeat=4),(tuple(rng.randrange(1<<64) for _ in range(4)) for _ in range(20000)))
        d=H.sha256();counts={'rows':0,'ordered_both':0,'raw_reversed_at_least_one':0,'length_wrap':0,'raw_zero_len':0,'ordered_zero_len_full_u64':0,'endpoint_touch_ordered':0,'contains_true':0,'overlaps_true':0,'ordered_contains_implies_overlap':0}
        for row in rows:
            a0,b0,c0,d0=row;expected=model(*row)
            assert all(call(h,row)==expected for h in (*cs,f,g))
            ordered=a0<=b0 and c0<=d0
            counts['rows']+=1;counts['ordered_both']+=ordered;counts['raw_reversed_at_least_one']+=not ordered;counts['length_wrap']+=not 0<=b0-a0+1<=U64
            counts['raw_zero_len']+=expected[0]==0;counts['ordered_zero_len_full_u64']+=a0==0 and b0==U64;counts['endpoint_touch_ordered']+=ordered and (b0==c0 or a0==d0)
            counts['contains_true']+=expected[1];counts['overlaps_true']+=expected[2]
            if ordered and expected[1]:assert expected[2];counts['ordered_contains_implies_overlap']+=1
            assert f[2](c0,d0,a0,b0)==expected[2] and g[2](c0,d0,a0,b0)==expected[2]
            d.update(struct.pack('<7Q',*row,*expected))
        assert all(counts.values())
        mutants=[(b'one:u64 = const() {"value":1}',b'one:u64 = const() {"value":0}',0,(5,5,5,5)),(b'left:bool = compare.le(a,c)',b'left:bool = compare.lt(a,c)',1,(5,5,5,5)),(b'left:bool = compare.le(a,d)',b'left:bool = compare.lt(a,d)',2,(5,5,5,5))]
        for i,(needle,replacement,index,w) in enumerate(mutants):
            assert src.count(needle)==1;bad,_=native(b,comp,src.replace(needle,replacement),'mut'+str(i));got=call(bad,w);expected=model(*w);assert got[index]!=expected[index] and all(got[j]==expected[j] for j in range(3) if j!=index)
        receipt={'status':'PASS','scope':'abstract supplied u64 endpoint arithmetic only; no resource or address interpretation','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_git_blob':'d7f98e1285d757b525e4c3f704276eabb99a5516','source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'native_elf_sha256':sha(x.with_suffix('.so').read_bytes()),'original_profiles':['O0','O2','O2-UBSan'],'cold_objects_identical':True,'actual_native_exports':3,'direct_relocations':0,'original_observations_per_profile':3*counts['rows'],'native_observations_per_cold_image':4*counts['rows'],'bool_raw_return_u8_exact':True,'compiled_independent_mutants_detected':len(mutants),'transcript_sha256':d.hexdigest(),**counts,'no_original_domain_restriction_invented':True,'actual_resources_accessed':0,'actual_allocations':0,'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
