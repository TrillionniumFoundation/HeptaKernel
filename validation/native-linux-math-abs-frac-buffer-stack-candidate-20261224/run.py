#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original math.h mult_frac and abs/abs_diff uniform LP64 numeric semantics."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct
import subprocess as S
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
from test_linux_int_pow_v1_native import sha,run,PIN,ERR

ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
OLD_PROVIDER=ROOT/'src/linux_mult_frac_scalar_v1.hepta'
OLD_ADAPTER=ROOT/'src/linux_math_abs_frac_values_v1.hepta'
PROVIDER=HERE/'scalar.hepta'
ADAPTER=HERE/'candidate.hepta'
LOCK=ROOT/'compatibility/native-linux-math-abs-frac-v1-linux-source-lock.json'
U64=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
DU='native_linux_div64_u64_scalar_v1';DS='native_linux_div64_s64_scalar_v1'
U='native_linux_mult_frac_u64_scalar_v1';SW='native_linux_mult_frac_i64_wrap_scalar_v1';T='native_linux_mult_frac_i64_strict_ok_v1';K='native_linux_mult_frac_i64_domain_ok_v1'

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+[lock['hia_dependency'],lock['prior_polynomial']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    old=(ROOT/lock['prior_polynomial']['path']).read_text()
    helpers='fn poly_div_ok'+old.split('\nfn poly_div_ok',1)[1].split('\nfn poly_frac_value',1)[0]+'\n'
    assert OLD_PROVIDER.read_text().endswith(helpers.replace('poly_','frac_'))
    return lock

def macro(h,n):
    out=[]
    for l in h[h.index('#define '+n+'('):].splitlines():
        out.append(l)
        if not l.endswith('\\'):break
    return '\n'.join(out)+'\n'

def source_c():
    lock=verify_lock();h=(ROOT/lock['files'][0]['path']).read_text()
    m=macro(h,'mult_frac')
    a=h[h.index('#define abs(x)'):h.index('/**\n * abs_diff')]
    df=macro(h,'abs_diff')
    return '#include <stdint.h>\ntypedef uint64_t u64;typedef int64_t s64;\n'+m+a+df+'''u64 uf(u64 x,u64 n,u64 d){return mult_frac(x,n,d);}
s64 sf(s64 x,s64 n,s64 d){return mult_frac(x,n,d);}
s64 ab(s64 x){return abs(x);}
u64 ud(u64 x,u64 y){return abs_diff(x,y);}
s64 sd(s64 x,s64 y){return abs_diff(x,y);}
'''

def refs(td):
    code=source_c();c=td/'original.c';c.write_text(code)
    profiles={}
    for wrap in (False,True):
        fs=[]
        for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            p=td/f'{wrap}_{name}.so';run(['gcc','-std=gnu11','-shared','-fPIC',*flags,*(['-fno-strict-overflow'] if wrap else []),c,'-o',p])
            l=C.CDLL(str(p));u,s,a,ud,sd=l.uf,l.sf,l.ab,l.ud,l.sd
            u.argtypes=[C.c_uint64]*3;u.restype=C.c_uint64
            s.argtypes=[C.c_int64]*3;s.restype=C.c_int64
            a.argtypes=[C.c_int64];a.restype=C.c_int64
            ud.argtypes=[C.c_uint64]*2;ud.restype=C.c_uint64
            sd.argtypes=[C.c_int64]*2;sd.restype=C.c_int64
            fs.append((u,s,a,ud,sd))
        profiles[wrap]=fs
    ub=td/'ub.c'
    ub.write_text(code+'''int main(int argc,char**argv){if(argc!=2)return 2;volatile s64 min=(-9223372036854775807L-1),max=9223372036854775807L,z=0,m=-1,t=2;volatile s64 r;switch(argv[1][0]){case '0':r=sf(7,3,z);break;case '1':r=sf(min,2,m);break;case '2':r=sf(max,t,1);break;case '3':r=sf(max-1,t,max);break;case '4':r=sf(3,max,t);break;case '5':r=ab(min);break;case '6':r=sd(max,min);break;case '7':r=uf(7,3,z);break;default:return 3;}(void)r;return 0;}
''')
    for wrap in (False,True):
        exe=td/f'ub_{wrap}'
        run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',*(['-fno-strict-overflow'] if wrap else []),ub,'-o',exe])
        for i in range(8):
            r=S.run([str(exe),str(i)],capture_output=True)
            if wrap and 2<=i<=6:assert r.returncode==0,(wrap,i,r.stderr)
            else:assert r.returncode!=0 and b'runtime error' in r.stderr,(wrap,i,r.stderr)
    return profiles

def signed(v):return ((v+(1<<63))%(1<<64))-(1<<63)

class UB(Exception):pass

def chk(v,wrap):
    if wrap:return signed(v)
    if not MIN<=v<=MAX:raise UB
    return v

def tr(n,d):
    if d==0 or (n==MIN and d==-1):raise UB
    q=abs(n)//abs(d)
    return -q if (n<0)!=(d<0) else q

def model(k,x,n,d):
    if k>7:return ERR,None
    if k<3:
        if d==0:return ERR,None
        if k==0:
            q,r=divmod(x,d)
            return 0,(((q*n)&U64)+(((r*n)&U64)//d))&U64
        sx,sn,sd=map(signed,(x,n,d));wrap=(k==2)
        try:
            q=tr(sx,sd);r=sx-q*sd
            return 0,chk(chk(q*sn,wrap)+tr(chk(r*sn,wrap),sd),wrap)&U64
        except UB:return ERR,None
    if d or (k in (3,4) and n):return ERR,None
    if k==5:return 0,abs(x-n)
    sx,sn=map(signed,(x,n))
    v=abs(sx) if k in (3,4) else abs(sx-sn)
    if v>MAX and k in (3,6):return ERR,None
    return 0,v&U64

def make_obj(compiler,raw,obj):
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    l=C.CDLL(str(path));u=getattr(l,U);s=getattr(l,'native_linux_mult_frac_i64_wrap_scalar_v1');t=getattr(l,T);k=getattr(l,K);a=l.native_linux_math_abs_frac_values_v1
    u.argtypes=[C.c_uint64]*3;u.restype=C.c_uint64
    for f in (s,t,k):f.argtypes=[C.c_int64]*3
    s.restype=C.c_int64;t.restype=C.c_bool;k.restype=C.c_bool
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    return u,s,t,k,a

def checked(f,k,x,n,d,il=32,ol=8,skew=0):
    raw=b'\x91'*16+struct.pack('<4Q',k,x,n,d)+b'\x2c'*40
    i=C.create_string_buffer(raw);sent=b'\xa8'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+8:]==sent[pos+8:]+b'\0'
    return status,struct.unpack_from('<Q',o.raw,pos)[0]

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);ps=PROVIDER.read_bytes();ad=ADAPTER.read_bytes();dep=(ROOT/lock['hia_dependency']['path']).read_bytes()
        objs=[td/f'{n}.o' for n in ('div','provider','adapter')]
        cold=[td/f'{n}_cold.o' for n in ('div','provider','adapter')]
        for raw,obj,repeat in zip([dep,ps,ad],objs,cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        assert sha(objs[0].read_bytes())==lock['hia_dependency']['object_sha256']
        assert set(run(['nm','-u',objs[1]]).decode().split()[1::2])=={DU,DS}
        assert set(run(['nm','-u',objs[2]]).decode().split()[1::2])=={U,'native_linux_mult_frac_i64_wrap_scalar_v1',T,K}
        r1=run(['readelf','-Wr',objs[1]]).decode();r2=run(['readelf','-Wr',objs[2]]).decode()
        assert r1.count('R_X86_64_PLT32')==5 and r1.count(DU)==2 and r1.count(DS)==3
        assert r2.count('R_X86_64_PLT32')==4
        so1,so2,so3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        pairs=[link(so1,*objs),link(so2,*cold),link(so3,*reversed(cold))]
        assert so1.read_bytes()==so2.read_bytes()
        oldp,olda=td/'old-provider.o',td/'old-adapter.o'
        make_obj(compiler,OLD_PROVIDER.read_bytes(),oldp);make_obj(compiler,OLD_ADAPTER.read_bytes(),olda)
        pairs.append(link(td/'old.so',objs[0],oldp,olda))
        guard_rows=bytearray()
        def record(k,x,n,d,il=32,ol=8):
            status,val=model(k,x,n,d) if (il,ol)==(32,8) else (ERR,None)
            guard_rows.extend(struct.pack('<8Q',k,x,n,d,il,ol,status,0 if val is None else val))
        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(objs[1]),str(objs[2])],capture_output=True)
        assert miss.returncode!=0 and DU.encode() in miss.stderr and DS.encode() in miss.stderr
        wrong=ps.replace(DU.encode()+b'(u64,u64)',DU.encode()+b'(u64,u32)')
        assert wrong!=ps and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td);rng=random.Random(0xABC7)
        ue=[0,1,2,3,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,U64-1,U64]
        se=[MIN,MIN+1,-(1<<32),-3,-2,-1,0,1,2,3,1<<32,MAX-1,MAX]
        rows=[(0,x,n,d) for x,n,d in itertools.product(ue,repeat=3) if d]
        rows.extend((0,rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(30000))
        sr=list(itertools.product(se,repeat=3))+list(itertools.product(range(-8,9),repeat=3))
        sr.extend(tuple(rng.randrange(MIN,MAX+1) for _ in range(3)) for _ in range(30000))
        for x,n,d in sr:
            if d:rows.extend((k,x&U64,n&U64,d&U64) for k in (1,2))
        for x in se+[rng.randrange(MIN,MAX+1) for _ in range(10000)]:
            rows.extend((k,x&U64,0,0) for k in (3,4))
        for x,n in list(itertools.product(ue,repeat=2))+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(15000)]:
            rows.append((5,x,n,0))
        for x,n in list(itertools.product(se,repeat=2))+[(rng.randrange(MIN,MAX+1),rng.randrange(MIN,MAX+1)) for _ in range(15000)]:
            rows.extend((k,x&U64,n&U64,0) for k in (6,7))
        digest=hashlib.sha256();counts=[0]*8;refused=[0]*8;mathdiff=[0]*8
        for j,row in enumerate(rows):
            k,x,n,d=row;want=model(*row);record(*row)
            for u,s,t,dom,a in pairs:
                if k==0:assert u(x,n,d)==want[1]
                if k in (1,2):
                    args_i=tuple(map(signed,(x,n,d)))
                    assert t(*args_i)==(model(1,x,n,d)[0]==0)
                    assert dom(*args_i)==(model(2,x,n,d)[0]==0)
                    if dom(*args_i):assert s(*args_i)&U64==model(2,x,n,d)[1]
                assert checked(a,*row,skew=j%8)==want,(row,want)
            if want[0]!=0:
                refused[k]+=1;continue
            counts[k]+=1
            wrap=k in (2,4,7)
            for u,s,ab,ud,sd in originals[wrap]:
                if k==0:v=u(x,n,d)
                elif k in (1,2):v=s(*map(signed,(x,n,d)))&U64
                elif k in (3,4):v=ab(signed(x))&U64
                elif k==5:v=ud(x,n)
                else:v=sd(signed(x),signed(n))&U64
                assert v==want[1],row
            if k==0:ideal=(x*n//d)&U64
            elif k in (1,2):
                xi,ni,di=map(signed,(x,n,d))
                q=abs(xi*ni)//abs(di)
                if ((xi*ni)<0)!=(di<0):q=-q
                ideal=q&U64
            elif k in (3,4):ideal=abs(signed(x))&U64
            elif k==5:ideal=abs(x-n)
            else:ideal=abs(signed(x)-signed(n))&U64
            if ideal!=want[1]:mathdiff[k]+=1
            digest.update(struct.pack('<5Q',*row,want[1]))
        assert mathdiff[1]==0
        assert model(0,U64-1,2,U64)==(0,0) and ((U64-1)*2)//U64==1
        assert model(1,MAX-1,2,MAX)==(ERR,None) and model(2,MAX-1,2,MAX)==(0,0)
        assert model(3,MIN&U64,0,0)==(ERR,None) and model(4,MIN&U64,0,0)==(0,1<<63)
        assert model(6,MAX,MIN&U64,0)==(ERR,None) and model(7,MAX,MIN&U64,0)==(0,U64)
        other=0
        for _,_,_,_,a in pairs:
            for row in [(0,7,3,0),(1,7,3,0),(2,7,3,0),(3,7,1,0),(4,7,0,1),(5,7,3,1),(8,1,1,0)]:
                assert checked(a,*row)==(ERR,None);other+=1
                if a is pairs[0][4]:record(*row)
            for il in (0,1,8,24,31,32,33,40):
                for ol in (0,1,7,8,9,16,24,32):
                    if(il,ol)==(32,8):continue
                    assert checked(a,0,3,7,2,il,ol)==(ERR,None);other+=1
                    if a is pairs[0][4]:record(0,3,7,2,il,ol)
        mutations=[
            (ps,b'qprod:u64 = int.mul.wrap(q,n)',b'qprod:u64 = int.add.wrap(q,n)',0,(0,7,3,2)),
            (ps,b'sum:i64 = int.add.wrap(qprod,part)',b'sum:i64 = int.sub.wrap(qprod,part)',0,(2,7,3,2)),
            (ps,b'pvalid:bool = compare.le(pa,ps)',b'pvalid:bool = compare.le(ps,pa)',0,(1,7,3,2)),
            (ad,b'flip:u64 = int.sub.wrap(zero,mx)',b'flip:u64 = int.add.wrap(zero,mx)',1,(4,(-7)&U64,0,0)),
            (ps,b'ok:bool = compare.ne(ma,minval)',b'ok:bool = compare.eq(ma,minval)',0,(1,7,U64,1)),
            (ad,b'sl:bool = compare.lt(a,b)',b'sl:bool = compare.lt(b,a)',1,(7,3,7,0)),
        ]
        for j,(src,before,after,which,row) in enumerate(mutations):
            assert src.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,src.replace(before,after),m)
            os=objs[:];os[1+which]=m
            _,_,_,_,a=link(td/f'm{j}.so',*os)
            assert checked(a,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'guard_rows':len(guard_rows)//64,'guard_rows_sha256':sha(guard_rows),'old_provider_object_sha256':sha(oldp.read_bytes()),'old_adapter_object_sha256':sha(olda.read_bytes()),'status':'PASS','scope':'ordinary math.h uniform LP64 mult_frac and abs/abs_diff original unsigned, strict-signed and kernel-wrap values',
          'provider_source_sha256':sha(ps),'adapter_source_sha256':sha(ad),'compiler_sha256':PIN,
          'dependency_object_sha256':sha(objs[0].read_bytes()),'provider_object_sha256':sha(objs[1].read_bytes()),'adapter_object_sha256':sha(objs[2].read_bytes()),
          'linked_sha256':sha(so1.read_bytes()),'reverse_link_sha256':sha(so3.read_bytes()),'cold_objects_identical':True,
          'valid_rows_by_mode':counts,'valid_rows':sum(counts),'domain_refusal_rows_by_mode':refused,'domain_no_write_calls':sum(refused)*4,
          'mathematical_modulo_difference_rows_by_mode':mathdiff,'original_profiles':'GCC O0/O2/UBSan strict and kernel -fno-strict-overflow',
          'original_ub_process_failures':11,'kernel_wrap_ubsan_nonfailure_controls':5,
          'original_witnesses':{'unsigned_mult_frac':{'input':[U64-1,2,U64],'original':0,'ideal':1},
              'signed_mult_frac_wrap':{'input':[MAX-1,2,MAX],'original':0,'ideal':1},'abs_MIN_kernel_bits':1<<63,'abs_diff_MAX_MIN_kernel_bits':U64},
          'typed_external_relocations':{DU:2,DS:3,U:1,'native_linux_mult_frac_i64_wrap_scalar_v1':1,T:1,K:1},
          'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
          'other_no_write_refusal_calls':other,'compiled_mutants_detected':len(mutations),
          'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
