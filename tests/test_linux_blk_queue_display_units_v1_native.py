#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied numeric unit projections from original source expressions only."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-queue-display-units-v1-source-lock.json';SRC=ROOT/'src/linux_blk_queue_display_units_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32,U64=(1<<32)-1,(1<<64)-1;PROFILES=(12,14,16)
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    lines=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in lines}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,keep in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if keep else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'}
    return parts
def oracle(b,parts,flags,label,profile):
    sector,page,byte,kb,ra,discardfield,maxfield,pagefield=parts
    code=b'#include <stdint.h>\n_Static_assert(sizeof(unsigned long)==8,"LP64");\n#define __data_racy\n'+sector+b'\n'+page+b'\nstruct lim { '+discardfield+b' '+maxfield+b' };\nstruct qcopy { struct lim limits; };\nstruct bcopy { '+pagefield+b' };\nstruct copied {struct qcopy *queue;struct bcopy *bdi;};\n'
    code+=b'#define _field max_discard_sectors\nuint64_t original_bytes(unsigned int v) { struct qcopy q={{.max_discard_sectors=v}};struct copied d={.queue=&q};struct copied *disk=&d;return '+byte+b';}\n#undef _field\n'
    code+=b'#define _field max_sectors\nuint64_t original_kb(unsigned int v) { struct qcopy q={{.max_sectors=v}};struct copied d={.queue=&q};struct copied *disk=&d;return '+kb+b';}\n#undef _field\n'
    code+=b'uint64_t original_pages(unsigned long v) { struct bcopy b={.ra_pages=v};struct copied d={.bdi=&b};struct copied *disk=&d;return '+ra+b';}\n'
    c=b/(str(profile)+label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror','-DCONFIG_PAGE_SHIFT='+str(profile),*flags,'-fPIC','-shared',c,'-o',so]);lib=C.CDLL(str(so));f,g,h=lib.original_bytes,lib.original_kb,lib.original_pages
    f.argtypes=g.argtypes=[C.c_uint32];h.argtypes=[C.c_uint64];f.restype=g.restype=h.restype=C.c_uint64;return f,g,h
def native(b,comp,source,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=source,env={'PATH':''}));assert not run(['nm','-u',obj]).strip();so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f,g,h=lib.native_linux_blk_sector_bytes_display_value_v1,lib.native_linux_blk_sector_kb_display_value_v1,lib.native_linux_blk_page_kb_display_value_v1;f.argtypes=g.argtypes=[C.c_uint32];h.argtypes=[C.c_uint64,C.c_uint32];f.restype=g.restype=h.restype=C.c_uint64;return f,g,h,obj
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;a.build.mkdir(parents=True,exist_ok=True);source=SRC.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original,a.linux_git);cs={i:[oracle(b,parts,flags,label,i) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))] for i in PROFILES}
        f,g,h,x=native(b,comp,source,'a');f2,g2,h2,y=native(b,comp,source,'b');assert x.read_bytes()==y.read_bytes()
        rng=random.Random(0xD15A);sectors=sorted({0,1,2,3,511,512,513,1<<23,(1<<23)-1,(1<<23)+1,U32,*[v for k in range(1,32) for v in ((1<<k)-1,1<<k,(1<<k)+1)]});sectors.extend(rng.randrange(1<<32) for _ in range(16000))
        d=H.sha256();wide=0;odd=0
        for n in sectors:
            r=n*512;k=n//2
            assert f(n)==f2(n)==r and g(n)==g2(n)==k
            for functions in cs.values():
                assert all(c[0](n)==r and c[1](n)==k for c in functions)
            wide+=r>U32;odd+=n%2;d.update(struct.pack('<3Q',n,r,k))
        pages=sorted({0,1,2,U64,*[v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1)]});pages.extend(rng.randrange(1<<64) for _ in range(16000))
        wraps={i:0 for i in PROFILES}
        for profile in PROFILES:
            for n in pages:
                expected=(n*2**(profile-10))&U64;assert h(n,profile)==h2(n,profile)==expected and all(c[2](n)==expected for c in cs[profile])
                wraps[profile]+=n*2**(profile-10)>U64;d.update(struct.pack('<3Q',profile,n,expected))
        invalid_profiles=[*range(0,12),13,15,17,31,63,U32]
        for profile in invalid_profiles:
            for n in (0,1,U64):assert h(n,profile)==h2(n,profile)==U64
        mutations=[(b'shift:u64 = const() {"value":9}',b'shift:u64 = const() {"value":8}',0),(b'shift:u64 = const() {"value":1}',b'shift:u64 = const() {"value":2}',1),(b'ten:u64 = const() {"value":10}',b'ten:u64 = const() {"value":11}',2)]
        for i,(needle,repl,index) in enumerate(mutations):
            assert source.count(needle)==1;mut=native(b,comp,source.replace(needle,repl),'mut'+str(i));assert (mut[index](13,12)!=52 if index==2 else mut[index](13)!=((13*512) if i==0 else 13//2))
        receipt={'status':'PASS','scope':'explicit copied unit display numbers only','sector_rows':len(sectors),'two_sector_conversion_rows':2*len(sectors),'wide_sector_byte_results':wide,'odd_sector_floor_cases':odd,'page_rows_per_profile':len(pages),'page_conversion_profiles':list(PROFILES),'page_conversion_rows':len(pages)*len(PROFILES),'page_unsigned_wrap_counts':wraps,'invalid_profile_refusals_per_native':len(invalid_profiles)*3,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':5,'native_cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'compiled_semantic_mutants_detected':len(mutations),'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
