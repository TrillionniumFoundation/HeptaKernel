#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit copied fixed-point number display, never a live weight."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-weight-display-v1-source-lock.json';SRC=ROOT/'src/linux_blk_weight_display_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U32=(1<<32)-1
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']};assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    ls=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in ls}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return parts
def get(lib,names):
    out=[]
    for n in names:f=getattr(lib,n);f.argtypes=[C.c_uint32];f.restype=C.c_uint32;out.append(f)
    return out
def oracle(b,parts,flags,label):
    cst,ty1,ty2,ex1,ex2=parts
    raw=b'#include <stdint.h>\ntypedef uint32_t u32;\nenum {\n'+cst+b'\n};\nstruct copied1{'+ty1+b'};struct copied2{'+ty2+b'};\n'
    raw+=b'u32 original1(u32 v){struct copied1 s={v};struct copied1 *iocg=&s;return '+ex1+b';}\nu32 original2(u32 v){struct copied2 s={v};struct copied2 *iocc=&s;return '+ex2+b';}\n'
    c=b/(label+'.c');c.write_bytes(raw);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);return get(C.CDLL(str(so)),['original1','original2'])
def native(b,comp,src,label):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=src,env={'PATH':''}));assert not run(['nm','-u',obj]).strip()
    so=obj.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    return get(C.CDLL(str(so)),['native_linux_blk_weight_display_value_v1'])[0],obj
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original,a.linux_git);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        f,x=native(b,comp,src,'a');g,y=native(b,comp,src,'b');assert x.read_bytes()==y.read_bytes()
        rng=random.Random(0x16);vals=[q*65536+r for q in range(65536) for r in (0,65535)];vals.extend(rng.randrange(1<<32) for _ in range(16000));d=H.sha256();fraction=0
        for value in vals:
            q,r=divmod(value,65536);assert f(value)==g(value)==q and all(fn(value)==q for pair in cs for fn in pair);fraction+=bool(r);d.update(struct.pack('<2Q',value,q))
        old=b'shift:u32 = const() {"value":16}';assert src.count(old)==1;mut,_=native(b,comp,src.replace(old,b'shift:u32 = const() {"value":15}'),'mut');assert mut(65536)!=65536//65536
        receipt={'status':'PASS','scope':'copied fixed-point display value only, no real weight or configuration','comparison_rows':len(vals),'whole_buckets_all_65536':True,'fraction_nonzero_rows':fraction,'two_original_expression_variants':True,'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':1,'original_profiles':['O0','O2','O2-UBSan'],'native_cold_objects_identical':True,'compiled_wrong_shift_mutation_detected':True,'transcript_sha256':d.hexdigest(),'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
