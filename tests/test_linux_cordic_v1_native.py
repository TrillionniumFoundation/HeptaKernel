#!/usr/bin/env python3
"""Ordinary Linux CORDIC fixed-point numerical parity, separate strict C and Linux wrap profiles."""
import argparse
import ctypes as C
from decimal import Decimal,localcontext
import hashlib
import json
import math
from pathlib import Path
import random
import re
import struct
import subprocess as S
import sys
import tempfile
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[1]
PROVIDER=ROOT/'src/linux_cordic_scalar_v1.hepta'
ADAPTER=ROOT/'src/linux_cordic_values_v1.hepta'
REF=ROOT/'tests/linux_reference/cordic_locked'
LOCK=ROOT/'compatibility/native-linux-cordic-v1-linux-source-lock.json'
P='native_linux_cordic_iq_packed_v1'
U32=(1<<32)-1;U64=(1<<64)-1
MIN32=-(1<<31);MAX32=(1<<31)-1

def verify_table():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        b=(REF/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    raw=(REF/'lib/math/cordic.c').read_text()
    original=[int(x) for x in re.findall(r'\d+',raw.split('static const s32 arctan_table[] = {')[1].split('};')[0])]
    with localcontext() as c:
        c.prec=85
        def atan(v):
            result=Decimal(0);power=v;k=0
            while True:
                term=power/Decimal(2*k+1)
                result+=term if k%2==0 else -term
                if abs(term)<Decimal('1e-82'):break
                power*=v*v;k+=1
            return result
        pi=16*atan(Decimal(1)/5)-4*atan(Decimal(1)/239)
        vals=[]
        gain=Decimal(1)
        for k in range(18):
            v=Decimal(1)/(2**k)
            theta=pi/4 if k==0 else atan(v)
            vals.append(int(theta*180/pi*65536+Decimal('.5')))
            gain*=(1+v*v).sqrt()
        gen=int(Decimal(65536)/gain+Decimal('.5'))
    assert vals==original and gen==39797
    table=run([sys.executable,ROOT/'tools/author_linux_cordic_table_v1.py'])
    assert PROVIDER.read_bytes().endswith(table)
    return vals,gen

def signed32(x):return ((x+(1<<31))%(1<<32))-(1<<31)

def trunc(a,b):return -((-a)//b) if a<0 else a//b

def model(theta,table,gen):
    fixed=signed32(theta*65536)
    s=-1 if fixed<0 else 1
    pre=signed32(fixed+s*180*65536)
    normalized=pre-trunc(pre,360*65536)*360*65536-s*180*65536
    rounded=(abs(normalized)+32768)//65536
    if normalized<0:rounded=-rounded
    sign=1
    if rounded>90:normalized-=180*65536;sign=-1
    elif rounded<-90:normalized+=180*65536;sign=-1
    x,y,angle=gen,0,0
    for k,v in enumerate(table):
        direction=1 if normalized>angle else -1
        x,y,angle=x-direction*(y//(1<<k)),y+direction*(x//(1<<k)),angle+direction*v
        assert MIN32<=min(x,y,angle) and max(x,y,angle)<=MAX32
    return x*sign,y*sign

def pack(i,q):return (i&U32)|((q&U32)<<32)

def refs(td):
    inc=td/'linux';inc.mkdir()
    (inc/'types.h').write_text('#include <stdint.h>\ntypedef int32_t s32;\n')
    (inc/'module.h').write_text('#define EXPORT_SYMBOL(x)\n#define MODULE_DESCRIPTION(x)\n#define MODULE_AUTHOR(x)\n#define MODULE_LICENSE(x)\n')
    (inc/'cordic.h').write_bytes((REF/'include/linux/cordic.h').read_bytes())
    wrap=td/'wrap.c'
    wrap.write_text('#include <stdint.h>\n#include <linux/cordic.h>\nuint64_t rec(int32_t theta){struct cordic_iq x=cordic_calc_iq(theta);return (uint32_t)x.i|((uint64_t)(uint32_t)x.q<<32);}\n')
    source=REF/'lib/math/cordic.c';out={}
    profiles=[
        ('strict_O0',['-O0']),('strict_O2',['-O2']),('strict_ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined']),
        ('kernel_O0',['-O0','-fno-strict-overflow']),('kernel_O2',['-O2','-fno-strict-overflow']),
        ('kernel_ubsan',['-O2','-fno-strict-overflow','-fsanitize=undefined','-fno-sanitize-recover=undefined']),
    ]
    for name,flags in profiles:
        so=td/(name+'.so')
        run(['gcc','-std=gnu11','-fPIC','-shared',*flags,'-I',td,source,wrap,'-o',so])
        f=C.CDLL(str(so)).rec;f.argtypes=[C.c_int32];f.restype=C.c_uint64
        out[name]=f
    ub=td/'ub.c'
    ub.write_text('#include <linux/cordic.h>\n#include <stdlib.h>\nint main(int argc,char**argv){if(argc!=2)return 2;volatile int theta=atoi(argv[1]);struct cordic_iq x=cordic_calc_iq(theta);volatile int a=x.i;(void)a;return 0;}\n')
    exe=td/'ub_strict'
    run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',td,source,ub,'-o',exe])
    for v in (-1,32768,32767,32588):
        r=S.run([str(exe),str(v)],capture_output=True)
        assert r.returncode!=0 and b'runtime error' in r.stderr,(v,r.stderr)
    return out

def compile_hia(compiler,raw,obj):
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));p=getattr(l,P);a=l.native_linux_cordic_values_v1
    p.argtypes=[C.c_int32];p.restype=C.c_uint64
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return p,a

def checked(a,theta,il=8,ol=16,skew=0):
    raw=b'\x75'*16+struct.pack('<Q',theta&U64)+b'\x27'*32
    i=C.create_string_buffer(raw);sent=b'\xd9'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=a(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    table,gen=verify_table()
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=PROVIDER.read_bytes();ad=ADAPTER.read_bytes()
        p,p2,a,a2=[td/f'{s}.o' for s in ('provider','provider_cold','adapter','adapter_cold')]
        for raw,obj in [(source,p),(source,p2),(ad,a),(ad,a2)]:compile_hia(compiler,raw,obj)
        assert p.read_bytes()==p2.read_bytes() and a.read_bytes()==a2.read_bytes()
        assert not run(['nm','-u',p]).strip()
        assert run(['nm','-u',a]).decode().split()==['U',P]
        rel=run(['readelf','-Wr',a]).decode();assert rel.count('R_X86_64_PLT32')==1 and rel.count(P)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(s,p,a),link(s2,p2,a2),link(s3,a2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(a)],capture_output=True)
        assert missing.returncode!=0 and P.encode() in missing.stderr
        wrong=ad.replace(P.encode()+b'(i32)',P.encode()+b'(u32)')
        assert wrong!=ad and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0xC0AD1C)
        vals=list(range(-32768,32768))
        vals.extend([MIN32,MIN32+1,MAX32-1,MAX32,1<<16,-(1<<16),32587,32588,32767,32768])
        vals.extend(rng.randrange(MIN32,MAX32+1) for _ in range(50000))
        digest=hashlib.sha256();strict=0;maxerr=0.;maxerr_case=None
        for j,v in enumerate(vals):
            result=model(v,table,gen);bits=pack(*result)
            # Full signed domain only for Linux/GCC wrapping, plus strict C-defined positive domain separately.
            assert all(originals[k](v)==bits for k in ('kernel_O0','kernel_O2','kernel_ubsan')),(v,result)
            if 0<=v<=32587:
                assert all(originals[k](v)==bits for k in ('strict_O0','strict_O2','strict_ubsan')),(v,result)
                strict+=1
            for pfun,afun in pairs:
                assert pfun(v)==bits and checked(afun,v,skew=j%8)==(0,result)
            assert model(((v+32768)%65536)-32768,table,gen)==result
            if -180<=v<=180:
                error=max(abs(result[0]-65536*math.cos(math.radians(v))),abs(result[1]-65536*math.sin(math.radians(v))))
                if error>maxerr:maxerr=error;maxerr_case=v
            digest.update(struct.pack('<iii',v,*result))
        assert maxerr<16
        refusal=0
        for _,fn in pairs:
            for bad in (MAX32+1,MIN32-1,1<<40,-(1<<40),0xffffffff,0x80000000):
                assert checked(fn,bad)==(ERR,None);refusal+=1
            for il in (0,1,4,7,8,9,16,24):
                for ol in (0,1,8,15,16,17,24,32):
                    if (il,ol)==(8,16):continue
                    assert checked(fn,45,il,ol)==(ERR,None);refusal+=1
        mutations=[
            (b'angle_gen:i64 = const() {"value":39797}',b'angle_gen:i64 = const() {"value":40000}'),
            (b'bound:i64 = const() {"value":18}',b'bound:i64 = const() {"value":17}'),
            (b'positive_dir:bool = compare.lt(xa,xt)',b'positive_dir:bool = compare.le(xa,xt)'),
            (b'v_0_1:i64 = const() {"value":2949120}',b'v_0_1:i64 = const() {"value":2900000}'),
        ]
        witnesses=[]
        for j,(before,after) in enumerate(mutations):
            assert source.count(before)==1
            m=td/f'm{j}.o';compile_hia(compiler,source.replace(before,after),m)
            _,f=link(td/f'm{j}.so',m,a)
            witness=next((v for v in range(-180,181) if checked(f,v)!=(0,model(v,table,gen))),None)
            assert witness is not None,j
            witnesses.append(witness)
        rec={'status':'PASS','scope':'ordinary Linux CORDIC signed Q16 sin/cos integer values; no signal or device path',
           'provider_source_sha256':sha(source),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
           'provider_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(a.read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'strict_c_defined_rows':strict,'linux_gcc_wrap_profile_rows':len(vals),'strict_c_undefined_ubsan_processes':4,
           'original_strict_profiles':['GCC O0','GCC O2','GCC O2 UBSan (only defined domain)'],
           'original_linux_profiles':['GCC O0 -fno-strict-overflow','GCC O2 -fno-strict-overflow','GCC O2 -fno-strict-overflow UBSan'],
           'independent_decimal_table_matches':len(table),'independent_decimal_gain_matches':True,
           'normal_angle_max_component_error_q16_counts':maxerr,'normal_angle_max_error_case_degrees':maxerr_case,
           'typed_external_relocations':{P:'R_X86_64_PLT32'},'missing_provider_link_refused':True,'typed_mismatch_compile_refused':True,
           'no_write_refusal_calls':refusal,'compiled_mutants_detected':len(mutations),'mutant_witnesses_degrees':witnesses,
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))

if __name__=='__main__':main()
