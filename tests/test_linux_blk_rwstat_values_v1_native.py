#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied sample numeric pair vs display total, no actual cgroup state."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-rwstat-values-v1-source-lock.json';SRC=ROOT/'src/linux_blk_rwstat_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original,git):
    lock=json.loads(LOCK.read_text());commit=lock['linux_commit'];assert commit=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']};assert all(ident(v)==lock['upstream'][p] for p,v in data.items())
    lines=run(['git','-C',git,'ls-tree',commit,'--',*data]).decode().splitlines();assert {l.split('\t')[1]:l.split('\t')[0].split()[2] for l in lines}=={p:ident(raw)['git_blob_sha1'] for p,raw in data.items()}
    parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return parts
def getf(lib,names):
    funcs=[]
    for name in names:
        f=getattr(lib,name);f.argtypes=[C.c_uint64]*5;f.restype=C.c_uint64;funcs.append(f)
    return funcs
def oracle(b,parts,flags,label):
    code=b'#include <stdint.h>\ntypedef uint64_t u64;\n'+b'\n'.join(parts[:2])+b'\nu64 original_pair(u64 a,u64 b,u64 c,u64 d,u64 e) {struct blkg_rwstat_sample tmp={{a,b,c,d,e}};\n'+parts[2]+b'\n}\n'
    code+=b'u64 original_display(u64 a,u64 b,u64 c,u64 d,u64 e) {struct blkg_rwstat_sample sample={{a,b,c,d,e}};const struct blkg_rwstat_sample *rwstat=&sample;u64 v;\n'+parts[3]+b'\nreturn v;}\n'
    q=b/(label+'.c');q.write_bytes(code);so=q.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',q,'-o',so]);return getf(C.CDLL(str(so)),['original_pair','original_display'])
def native(b,comp,source,label):
    q=b/(label+'.o');q.write_bytes(run([comp],input=source,env={'PATH':''}));assert not run(['nm','-u',q]).strip();so=q.with_suffix('.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,q]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    return getf(C.CDLL(str(so)),['native_linux_blk_rwstat_pair_total_value_v1','native_linux_blk_rwstat_display_total_value_v1']),q
def model(a,b,c,d,e):
    return (a+b)&U64,(a+b+e)&U64
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','linux-git','build'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;src=SRC.read_bytes()
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original,a.linux_git);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        f,x=native(b,comp,src,'a');g,y=native(b,comp,src,'b');assert x.read_bytes()==y.read_bytes()
        edge=(0,1,2,1<<63,U64-1,U64)
        rows=[(a,b,c,d,e) for a in edge for b in edge for c in (0,U64) for d in (0,U64) for e in edge]
        rng=random.Random(0xA57A7);rows.extend(tuple(rng.randrange(1<<64) for _ in range(5)) for _ in range(32000))
        d=H.sha256();stats={'pair_wrap':0,'display_wrap':0,'distinct_totals':0,'sync_async_nonzero':0}
        for row in rows:
            expected=model(*row);assert all(tuple(fn(*row) for fn in funcs)==expected for funcs in (*cs,f,g))
            altered=(row[0],row[1],row[2]^U64,row[3]^U64,row[4]);assert all(tuple(fn(*altered) for fn in funcs)==expected for funcs in (f,g))
            stats['pair_wrap']+=row[0]+row[1]>U64;stats['display_wrap']+=row[0]+row[1]+row[4]>U64;stats['distinct_totals']+=expected[0]!=expected[1];stats['sync_async_nonzero']+=bool(row[2] or row[3])
            d.update(struct.pack('<7Q',*row,*expected))
        assert all(stats.values())
        muts=[(b'total:u64 = int.add.wrap(read_count,write_count)',b'total:u64 = int.add.wrap(read_count,discard_count)',(1,2,3,4,7),0),(b'total:u64 = int.add.wrap(pair,discard_count)',b'total:u64 = int.add.wrap(pair,sync_count)',(1,2,3,4,7),1)]
        for i,(needle,replacement,witness,active) in enumerate(muts):
            assert src.count(needle)==1;bad,_=native(b,comp,src.replace(needle,replacement),'mut'+str(i));expected=model(*witness)
            assert bad[active](*witness)!=expected[active] and bad[1-active](*witness)==expected[1-active]
        receipt={'status':'PASS','scope':'copied sample totals only, no actual counter or cgroup','five_input_rows':len(rows),'pair_display_scalar_rows':2*len(rows),**stats,'sync_async_metamorphic_rows':len(rows),'compiler_sha256':PIN,'source_sha256':sha(src),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'exact_original_git_paths_verified':2,'native_cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'compiled_wrong_arithmetic_mutants_detected':len(muts),'other_total_unchanged_per_mutation':True,'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
