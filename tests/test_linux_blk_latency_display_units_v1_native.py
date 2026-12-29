#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied numeric display-unit conversion, no actual display/state."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-blk-latency-display-units-v1-source-lock.json';SRC=ROOT/'src/linux_blk_latency_display_units_v1.hepta'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';U64=(1<<64)-1
PINS=[('ef8a05240f1408792324d1036584e69fb1ed2fb1','b7726b81864d67696159e8697beb1f95e26a1c63','726b9ac0e2dbb711e07231ee31f8366cdf2900a45e4c215246b7dd2d64b8cca3','a254342e1c71929cb493e01085b1875755cb09fcc3d22613dc1885b4ac1cff3b'),('295ae1c1adec44decc355b1ed949c70a980ae798','cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61','7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103','2e6fe779abe46e7f1ed75a39836d189fed4ee7de44ea4aed8d5432ab20a9c52f')]
SYMS={'native_linux_div_u64_scalar_v1':1,'native_linux_div64_u64_scalar_v1':2}
NAMES=['native_linux_blk_latency_min_us_value_v1','native_linux_blk_latency_avg_us_value_v1','native_linux_blk_latency_win_ms_value_v1']
def sha(raw):return H.sha256(raw).hexdigest()
def ident(raw):return {'bytes':len(raw),'sha256':sha(raw),'git_blob_sha1':H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def validate(root):
    lock=json.loads(LOCK.read_text());assert lock['linux_commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';data={p:(root/Path(p).name).read_bytes() for p in lock['upstream']}
    assert all(ident(v)==lock['upstream'][p] for p,v in data.items());parts=[]
    for p,start,end,inc in lock['extraction_rules']:
        raw=data[p];i=raw.index(start.encode());j=raw.index(end.encode(),i);parts.append(raw[i:j+len(end.encode()) if inc else j])
    f=lock['fixture'];ret=(ROOT/f['path']).read_bytes();assert ret==b'\n\n'.join(parts)+b'\n' and ident(ret)=={k:v for k,v in f.items() if k!='path'};return parts
def getfuncs(lib,names):
    result=[]
    for name in names:
        f=getattr(lib,name);f.argtypes=[C.c_uint64];f.restype=C.c_uint64;result.append(f)
    return result
def oracle(b,parts,flags,label):
    code=b'#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n'+b'\n'.join(parts[:5])+b'\nstruct copied { '+b' '.join(parts[8:])+b' };\n'
    for name,field,expr,res in zip(('ref_min','ref_avg','ref_win'),('min_lat_nsec','lat_avg','cur_win_nsec'),parts[5:8],(b'',b'avg_lat',b'cur_win')):
        code+=f'u64 {name}(u64 value) {{ struct copied snap={{.{field}=value}};struct copied *iolat=&snap;\n'.encode()
        code+=(b'unsigned long long '+res+b';\n'+expr+b'\nreturn '+res+b';}' if res else b'return '+expr+b';}')+b'\n'
    c=b/(label+'.c');c.write_bytes(code);so=c.with_suffix('.so');run(['gcc','-Wall','-Wextra','-Werror',*flags,'-fPIC','-shared',c,'-o',so]);return getfuncs(C.CDLL(str(so)),['ref_min','ref_avg','ref_win'])
def compile(b,comp,src,label):
    q=b/(label+'.o');q.write_bytes(run([comp],input=src,env={'PATH':''}));return q
def link(b,label,objs):
    so=b/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*objs]);assert '(NEEDED)' not in run(['readelf','-Wd',so]).decode();return getfuncs(C.CDLL(str(so)),NAMES)
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','original','div-provider','div64-provider'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();assert sha(comp.read_bytes())==PIN;source=SRC.read_bytes();ps=[a.div_provider.read_bytes(),a.div64_provider.read_bytes()]
    for raw,(_,blob,src,_) in zip(ps,PINS):assert ident(raw)['git_blob_sha1']==blob and sha(raw)==src
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);parts=validate(a.original);cs=[oracle(b,parts,flags,label) for flags,label in ((['-O0'],'O0'),(['-O2'],'O2'),(['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],'ubsan'))]
        x,y=[[compile(b,comp,s,label+str(i)) for i,s in enumerate([source,*ps])] for label in ('a','b')];assert all(o.read_bytes()==p.read_bytes() for o,p in zip(x,y))
        for obj,pin in zip(x[1:],PINS):assert sha(obj.read_bytes())==pin[3] and not run(['nm','-u',obj]).strip()
        assert {line.split()[-1] for line in run(['nm','-u',x[0]]).decode().splitlines()}==set(SYMS)
        rel=run(['readelf','-Wr',x[0]]).decode();assert rel.count('R_X86_64_PLT32')==3 and all(rel.count(k)==n for k,n in SYMS.items())
        f,g=link(b,'forward',x),link(b,'reverse',y[::-1]);rng=random.Random(0x1A7)
        vals=sorted({0,1,999,1000,1001,999999,1000000,1000001,U64,*[v for k in range(1,64) for v in ((1<<k)-1,1<<k,(1<<k)+1)],*[v for divisor in (1000,1000000) for q in (0,1,2,3,1<<32,U64//divisor) for j in (-1,0,1) if 0<=(v:=q*divisor+j)<=U64]})
        vals.extend(rng.randrange(1<<64) for _ in range(24000));d=H.sha256();rems=[0,0,0];exact=[0,0,0]
        for value in vals:
            expected=(value//1000,value//1000,value//1000000)
            for funcs in (*cs,f,g):assert tuple(fn(value) for fn in funcs)==expected
            for i,div in enumerate((1000,1000,1000000)):rems[i]+=bool(value%div);exact[i]+=not value%div
            d.update(struct.pack('<4Q',value,*expected))
        for i,sym in ((1,'native_linux_div_u64_scalar_v1'),(2,'native_linux_div64_u64_scalar_v1')):
            r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*[v for j,v in enumerate(x) if j!=i]],capture_output=True);assert r.returncode!=0 and sym.encode() in r.stderr
        for i,needle,replacement in ((1,b'q:u64 = int.div.checked(dividend,d)',b'q:u64 = int.add.wrap(dividend,d)'),(2,b'q:u64 = int.div.checked(n,d)',b'q:u64 = int.add.wrap(n,d)')):
            raw=ps[i-1];assert needle in raw;bad=compile(b,comp,raw.replace(needle,replacement,1),'bad'+str(i));objs=x[:];objs[i]=bad;mut=link(b,'mut'+str(i),objs)
            val=1000001;got=tuple(fn(val) for fn in mut);expected=(1000,1000,1)
            if i==1:assert got[0]!=expected[0] and got[1:]==expected[1:]
            else:assert got[0]==expected[0] and got[1]!=expected[1] and got[2]!=expected[2]
        wrongtype=source.replace(b'(u64,u32) -> (u64)',b'(u64,u32) -> (u32)',1);r=S.run([str(comp)],input=wrongtype,env={'PATH':''},capture_output=True);assert r.returncode!=0 and not r.stdout
        receipt={'status':'PASS','scope':'explicit copied scalar unit projection, no actual display or settings','input_rows':len(vals),'scalar_conversion_rows':3*len(vals),'exact_multiple_counts':exact,'floor_remainder_counts':rems,'compiler_sha256':PIN,'source_sha256':sha(source),'native_object_sha256':sha(x[0].read_bytes()),'source_lock_sha256':sha(LOCK.read_bytes()),'div_provider_repository_commit':PINS[0][0],'div_provider_git_blob':PINS[0][1],'div_provider_source_sha256':PINS[0][2],'div_provider_object_sha256':PINS[0][3],'div64_provider_repository_commit':PINS[1][0],'div64_provider_git_blob':PINS[1][1],'div64_provider_source_sha256':PINS[1][2],'div64_provider_object_sha256':PINS[1][3],'actual_objects':3,'caller_relocations':3,'direct_relocations':3,'cold_objects_identical':True,'original_profiles':['O0','O2','O2-UBSan'],'transcript_sha256':d.hexdigest(),'missing_provider_link_refusals':2,'wrong_same_symbol_providers_detected':2,'nondependent_projection_bypasses':True,'typed_mismatch_refused':True,'real_display_or_logs':0,'live_block_devices_accessed':0,'production_integration':False}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
