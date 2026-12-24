#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original copied display-number projections; no actual state or output."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-ioc-display-values-v1-source-lock.json';SRC=ROOT/'src/linux_blk_ioc_display_values_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
U32,U64=(1<<32)-1,(1<<64)-1
PINS=[('295ae1c1adec44decc355b1ed949c70a980ae798','cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61','7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103','2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f'),
('ef8a05240f1408792324d1036584e69fb1ed2fb1','b7726b81864d67696159e8697beb1f95e26a1c63','726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b')]
SYMS={'native_linux_div64_u64_scalar_v1':1,'native_linux_div_u64_scalar_v1':3,'native_linux_div_u64_remainder_scalar_v1':2}
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(original):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    data={p:(original/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items());parts=[]
    for path,start,end,inc in lock['extraction_rules']:
        raw=data[path];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'}
    return parts
def oracle(b,parts,flags,label):
    unit,constants,macro,div,stmt,display,*tail=parts
    ppm=tail[:4];enum,qosfield,ratefield=tail[4:]
    code=b'#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n'+unit+b'\nenum {\n'+constants+b'\n};\n'+macro+b'\n'+div+b'\n'+enum+b'\nstruct copy { '+ratefield+b' struct { '+qosfield+b' } params; };\n'
    code+=b"""
#define data_race(x) (x)
static u64 pack(unsigned whole,unsigned frac) {return ((u64)whole<<32)|frac;}
u64 original_rate(u64 value) {
    struct copy snapshot={.vtime_base_rate=value};struct copy *ioc=&snapshot;
"""+stmt+b'\n return pack('+display+b');\n}\n'
    code+=b'void original_ppm(u32 r,u32 w,u32 min,u32 max,u64 *out) {\n  struct copy snapshot={.params.qos={[QOS_RPPM]=r,[QOS_WPPM]=w,[QOS_MIN]=min,[QOS_MAX]=max}};struct copy *ioc=&snapshot;\n'
    for i,expr in enumerate(ppm):code+=f'  out[{i}]=pack('.encode()+expr+b');\n'
    code+=b'}\n'
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so])
    lib=C.CDLL(str(so));f,g=lib.original_rate,lib.original_ppm;f.argtypes=[C.c_uint64];f.restype=C.c_uint64;g.argtypes=[C.c_uint32]*4+[C.POINTER(C.c_uint64)];g.restype=None;return f,g
def compile(b,comp,raw,label):
    q=b/(label+'.o');q.write_bytes(run([comp],input=raw,env={'PATH':''}));return q
def link(b,label,objs):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
    lib=C.CDLL(str(so));f,g=lib.native_linux_blk_ioc_vrate_display_v1,lib.native_linux_blk_ioc_ppm_display_v1;f.argtypes=[C.c_uint64];f.restype=C.c_uint64;g.argtypes=[C.c_uint32];g.restype=C.c_uint64;return f,g
def rate(v):
    q=((v*10000+68719)&U64)//137438
    a,b=divmod(q&U32,100);return a<<32|b
def ppm(v):
    a,b=divmod(v,10000);return a<<32|b//100
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','original','div64-provider','div-provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;source=SRC.read_bytes();providers=[a.div64_provider.read_bytes(),a.div_provider.read_bytes()]
    for raw,(_,blob,src,_) in zip(providers,PINS):assert ident(raw)['git_blob_sha1']==blob and sha(raw)==src
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as temp:
        b=Path(temp);parts=validate(a.original);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        x,y=[[compile(b,comp,raw,label+str(i)) for i,raw in enumerate([source,*providers])] for label in ('a','b')]
        assert all(o.read_bytes()==p.read_bytes() for o,p in zip(x,y))
        for obj,pin in zip(x[1:],PINS):assert sha(obj.read_bytes())==pin[3] and not run(['nm','-u',obj]).strip()
        rel=run(['readelf','-Wr',x[0]]).decode();assert rel.count('R_X86_64_PLT32')==sum(SYMS.values())
        assert {line.split()[-1] for line in run(['nm','-u',x[0]]).decode().splitlines()}==set(SYMS)
        for sym,count in SYMS.items():assert rel.count(sym)==count
        f,g=link(b,'forward',x),link(b,'reverse',y[::-1])
        rng=random.Random(0x10CD15);rates=sorted({0,1,137437,137438,137439,U64,*[v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1)],*[max(0,min(U64,v+j)) for v in (U64//10000,(U64-68719)//10000,((1<<32)*137438)//10000) for j in range(-5,6)]})
        rates.extend(range(137438-100,137438+101));rates.extend(rng.randrange(1<<64) for _ in range(24000))
        d=H.sha256();stats={'multiply_wrap':0,'addition_wrap':0,'narrow_wrap':0,'fraction_nonzero':0}
        for v in rates:
            expected=rate(v);assert all(c(v)==expected for c in (cs[0][0],cs[1][0],cs[2][0],f[0],g[0]))
            product=v*10000;stats['multiply_wrap']+=product>U64;stats['addition_wrap']+=(product&U64)+68719>U64;stats['narrow_wrap']+=((product+68719)&U64)//137438>U32;stats['fraction_nonzero']+=bool(expected&U32)
            d.update(struct.pack('<2Q',v,expected))
        assert all(stats.values()),stats
        vals=sorted({0,1,99,100,101,9999,10000,10001,U32,*[v for k in range(1,32) for v in ((1<<k)-1,1<<k,(1<<k)+1)]})
        vals.extend(rng.randrange(1<<32) for _ in range(16000));rows=[(v,vals[(i+1)%len(vals)],vals[(i+7)%len(vals)],vals[(i+17)%len(vals)]) for i,v in enumerate(vals)]
        for row in rows:
            expected=tuple(ppm(v) for v in row)
            for _,c in cs:
                out=(C.c_uint64*4)();c(*row,out);assert tuple(out)==expected
            for pair in (f,g):assert tuple(pair[1](v) for v in row)==expected
            d.update(struct.pack('<8Q',*row,*expected))
        for i,sym in ((1,'native_linux_div64_u64_scalar_v1'),(2,'native_linux_div_u64_scalar_v1')):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[obj for j,obj in enumerate(x) if i!=j]],capture_output=True);assert r.returncode!=0 and sym.encode() in r.stderr
        # Safe compiled same-symbol arithmetic negatives using nonzero divisors.
        edits=[(1,b'q:u64 = int.div.checked(n,d)',b'q:u64 = int.sub.wrap(n,d)'),(2,b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)')]
        for i,needle,replacement in edits:
            raw=providers[i-1];assert needle in raw;mut=compile(b,comp,raw.replace(needle,replacement,1),'wrong'+str(i));objs=x[:];objs[i]=mut;bad=link(b,'mut'+str(i),objs)
            assert bad[0](137438)!=rate(137438)
            if i==1:assert bad[1](12345)==ppm(12345)
            else:assert bad[1](12345)!=ppm(12345)
        wrongtype=source.replace(b'(u64,u64) -> (u64)',b'(u64,u64) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'copied numeric display components only, not rate or config','rate_rows':len(rates),'ppm_four_field_rows':len(rows),'ppm_scalar_rows':4*len(rows),**stats,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x[0].read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'div64_provider_repository_commit':PINS[0][0],'div64_provider_git_blob':PINS[0][1],'div64_provider_source_sha256':PINS[0][2],'div64_provider_object_sha256':PINS[0][3],'div_provider_repository_commit':PINS[1][0],'div_provider_git_blob':PINS[1][1],'div_provider_source_sha256':PINS[1][2],'div_provider_object_sha256':PINS[1][3],'actual_objects':3,'caller_relocations':sum(SYMS.values()),'direct_relocations':sum(SYMS.values()),'cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'missing_provider_link_refusals':2,'compiled_wrong_provider_controls':2,'nonrate_bypass':True,'typed_mismatch_refused':True,'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
