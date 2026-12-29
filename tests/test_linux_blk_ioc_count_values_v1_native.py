#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit copied count arithmetic; no live samples, counters or control."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-ioc-count-values-v1-source-lock.json';SRC=ROOT/'src/linux_blk_ioc_count_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';PROV='native_linux_div64_u64_scalar_v1';U32=(1<<32)-1
PHEAD='295ae1c1adec44decc355b1ed949c70a980ae798';PBLOB='cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61';PSHA='7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103';POBJ='2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f'
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items());parts=[]
    for path,start,end,inc in lock['extraction_rules']:
        raw=data[path];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'}
    return parts
def oracle(b,parts,flags,label):
    const,macro,div,statement,total=parts
    code=b'#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\nenum {\n'+const+b'\n};\n'+macro+b'\n'+div+b'\n'
    code+=b'u32 original_ppm(u32 met,u32 missed) {u32 nr_met[2]={met,0};u32 nr_missed[2]={missed,0};u32 missed_ppm_ar[2]={0};int rw=0;\n'+statement+b'\nreturn missed_ppm_ar[0];}\n'
    code+=b'enum {READ=0,WRITE=1};\nu32 original_count(u32 a,u32 b,u32 c,u32 d) {u32 nr_met[2]={a,b},nr_missed[2]={c,d},v;u32 *nr_done=&v;\n'+total+b'\nreturn v;}\n'
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);lib=C.CDLL(str(so));f,g=lib.original_ppm,lib.original_count
    f.argtypes=[C.c_uint32]*2;f.restype=C.c_uint32;g.argtypes=[C.c_uint32]*4;g.restype=C.c_uint32;return f,g
def native(b,comp,source,provider,label,reverse=False):
    obj=b/(label+'.o');obj.write_bytes(run([comp],input=source,env={'PATH':''}));assert run(['nm','-u',obj]).decode().split()==['U',PROV]
    rel=run(['readelf','-Wr',obj]).decode();assert rel.count('R_X86_64_PLT32')==rel.count(PROV)==1;so=obj.with_suffix('.so')
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*([provider,obj] if reverse else [obj,provider])]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f,g=lib.native_linux_blk_ioc_missed_ppm_value_v1,lib.native_linux_blk_ioc_done_count_value_v1
    f.argtypes=[C.c_uint32]*2;f.restype=C.c_uint32;g.argtypes=[C.c_uint32]*4;g.restype=C.c_uint32;return f,g,obj
def model(met,missed):
    n=(met+missed)&U32
    if not n:return 0
    q,r=divmod(missed*1000000,n);return (q+bool(r))&U32
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','original','build','provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;source=SRC.read_bytes();raw=a.provider.read_bytes()
    assert sha(raw)==PSHA and ident(raw)['git_blob_sha1']==PBLOB
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        b=Path(tmp);ps=[b/'provider-a.o',b/'provider-b.o']
        for q in ps:q.write_bytes(run([comp],input=raw,env={'PATH':''}));assert sha(q.read_bytes())==POBJ and not run(['nm','-u',q]).strip()
        f,g,x=native(b,comp,source,ps[0],'a');f2,g2,y=native(b,comp,source,ps[1],'b',True);assert x.read_bytes()==y.read_bytes()
        parts=validate(a.original);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        edges=sorted({0,1,2,3,999999,1000000,1000001,U32,*[v for k in range(1,32) for v in ((1<<k)-1,1<<k,(1<<k)+1)]})
        rows=[(m,n) for m in edges for n in edges];rng=random.Random(0xC017)
        for _ in range(24000):
            m=rng.randrange(1<<32);n=rng.randrange(1<<32)
            if _%4==0:n=((1<<32)-m+(_%7-3))&U32
            rows.append((m,n))
        d=H.sha256();stats={'sum_wrap':0,'wrapped_zero':0,'quotient_narrow_wrap':0,'noninteger_round_up':0,'zero_denominator_bypass':0}
        for row in rows:
            expected=model(*row);assert all(fn(*row)==expected for fn in (f,f2,cs[0][0],cs[1][0],cs[2][0])),row
            met,missed=row;n=(met+missed)&U32
            stats['sum_wrap']+=met+missed>U32;stats['wrapped_zero']+=met+missed>U32 and n==0;stats['zero_denominator_bypass']+=n==0
            if n:
                q,r=divmod(missed*1000000,n);stats['quotient_narrow_wrap']+=q+bool(r)>U32;stats['noninteger_round_up']+=bool(r)
            d.update(struct.pack('<3Q',*row,expected))
        assert all(stats.values()),stats
        totals=[(a,b,c,e) for a in (0,1,U32) for b in (0,1,U32) for c in (0,1,U32) for e in (0,1,U32)]
        totals.extend(tuple(rng.randrange(1<<32) for _ in range(4)) for _ in range(16000));tw=0
        for row in totals:
            expected=sum(row)&U32;assert all(fn(*row)==expected for fn in (g,g2,cs[0][1],cs[1][1],cs[2][1]));tw+=sum(row)>U32;d.update(struct.pack('<5Q',*row,expected))
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',x],capture_output=True);assert missing.returncode!=0 and PROV.encode() in missing.stderr
        needle=b'q:u64 = int.div.checked(n,d)';assert needle in raw;bad=b/'provider-mut.o';bad.write_bytes(run([comp],input=raw.replace(needle,b'q:u64 = int.add.wrap(n,d)',1),env={'PATH':''}));mf,mg,_=native(b,comp,source,bad,'bad')
        assert mf(1,2)!=model(1,2) and mf(1,U32)==0 and mg(U32,U32,1,2)==((U32*2+3)&U32)
        mutations=[(b'rounded:u64 = int.sub.wrap(add,one)',b'rounded:u64 = int.sub.wrap(p,one)',(1,2)),(b'scale:u64 = const() {"value":1000000}',b'scale:u64 = const() {"value":100}',(1,2))]
        for i,(needle,replacement,witness) in enumerate(mutations):
            assert source.count(needle)==1;m,_,_=native(b,comp,source.replace(needle,replacement),ps[0],'mut'+str(i));assert m(*witness)!=model(*witness)
        wrongtype=source.replace(b'(u64,u64) -> (u64)',b'(u64,u64) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'explicit copied statistical count arithmetic only, no live data or control','missed_ppm_rows':len(rows),'done_count_rows':len(totals),**stats,'total_wrap':tw,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x.read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'provider_repository_commit':PHEAD,'provider_git_blob':PBLOB,'provider_source_sha256':PSHA,'provider_object_sha256':POBJ,'actual_objects':2,'caller_relocations':1,'direct_relocations':1,'original_profiles':['O0','O2','O2-UBSan'],'cold_objects_identical':True,'transcript_sha256':d.hexdigest(),'missing_provider_link_refused':True,'wrong_same_symbol_provider_detected':True,'wrong_provider_wrapped_zero_and_total_bypass':True,'compiled_caller_mutations_detected':len(mutations),'typed_mismatch_refused':True,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
