#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original unsigned/signed math64 rounding and wide round-up numeric helpers."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import random
import re
import struct
import subprocess as S
import tempfile
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tests"))
from test_linux_int_pow_v1_native import sha,run,PIN,ERR
from test_linux_wide_mul_div_v1_native import originals_source

ROOT=Path(__file__).resolve().parents[2]
OLD=ROOT/'src/linux_math64_round_values_v1.hepta'
SRC=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-math64-round-v1-linux-source-lock.json'
U32=(1<<32)-1;U64=(1<<64)-1;MIN=-(1<<63);MAX=(1<<63)-1
SYMS=['native_linux_div_u64_scalar_v1','native_linux_div64_u64_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1','native_linux_mul_u64_add_u64_div_u64_fit_scalar_v1']

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+lock['hia_dependencies']:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def macro(h,name):
    s=h[h.index('#define '+name+'('):].splitlines()
    lines=[]
    for l in s:
        lines.append(l)
        if not l.endswith('\\'):break
    return '\n'.join(lines)+'\n'

def source_c():
    lock=verify_lock();h=(ROOT/lock['files'][0]['path']).read_text()
    lp=h.split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    helpers=[re.search(r'static inline [us]64 '+name+r'\([^\n]*\)\n\{.*?\n\}',h if name in ('div_u64','div_s64') else lp,re.S).group(0) for name in ('div64_u64','div_u64_rem','div_s64_rem','div_u64','div_s64')]
    names=['DIV64_U64_ROUND_UP','DIV_U64_ROUND_UP','DIV64_U64_ROUND_CLOSEST','DIV_U64_ROUND_CLOSEST','DIV_S64_ROUND_CLOSEST']
    macros=''.join(macro(h,n) for n in names)
    roundfn=re.search(r'static inline u64 roundup_u64\([^\n]*\)\n\{.*?\n\}',h,re.S).group(0)
    base='#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;typedef int64_t s64;typedef int32_t s32;\n'
    wrappers='''u64 r0(u64 a,u64 d){return DIV64_U64_ROUND_UP(a,d);}
u64 r1(u64 a,u32 d){return DIV_U64_ROUND_UP(a,d);}
u64 r2(u64 a,u64 d){return DIV64_U64_ROUND_CLOSEST(a,d);}
u64 r3(u64 a,u32 d){return DIV_U64_ROUND_CLOSEST(a,d);}
u64 r4(u64 a,u32 d){return roundup_u64(a,d);}
s64 r5(s64 a,s32 d){return DIV_S64_ROUND_CLOSEST(a,d);}
'''
    return base+'\n'.join(helpers)+'\n'+macros+roundfn+'\n'+wrappers,macro(h,'mul_u64_u64_div_u64_roundup')

def refs(td):
    code,wide_macro=source_c();f=td/'ordinary.c';f.write_text(code)
    cs={}
    for mode in (False,True):
        profiles=[]
        for n,fl in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            p=td/f'ordinary_{mode}_{n}.so'
            run(['gcc','-std=gnu11','-shared','-fPIC',*fl,*(['-fno-strict-overflow'] if mode else []),f,'-o',p])
            l=C.CDLL(str(p));fs=[]
            for k in range(6):
                fun=getattr(l,'r'+str(k))
                fun.argtypes=[C.c_int64,C.c_int32] if k==5 else [C.c_uint64,C.c_uint64 if k in (0,2) else C.c_uint32]
                fun.restype=C.c_int64 if k==5 else C.c_uint64;fs.append(fun)
            profiles.append(fs)
        cs[mode]=profiles
    g,x86=originals_source();wide=[]
    for name,base in [('generic',g),('x86',x86)]:
        src=td/(name+'.c')
        src.write_text(base+wide_macro+'\nu64 wr(u64 a,u64 b,u64 d){return mul_u64_u64_div_u64_roundup(a,b,d);}\n')
        fs=[]
        for n,fl in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            p=td/f'{name}_{n}.so';run(['gcc','-std=gnu11','-shared','-fPIC',*fl,src,'-o',p])
            fn=C.CDLL(str(p)).wr;fn.argtypes=[C.c_uint64]*3;fn.restype=C.c_uint64;fs.append(fn)
        wide.append(fs)
    ub=td/'ub.c'
    ub.write_text(code+'''int main(int argc,char**argv){if(argc!=2)return 2;volatile s64 min=(-9223372036854775807L-1),max=9223372036854775807L;volatile s32 z=0,m=-1,p=2;volatile s64 r;switch(argv[1][0]){case '0':r=r5(max,p);break;case '1':r=r5(min,p);break;case '2':r=r5(min,m);break;case '3':r=r5(17,z);break;default:return 3;}(void)r;return 0;}
''')
    for wrap in (False,True):
        exe=td/f'ub_{wrap}'
        run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',*(['-fno-strict-overflow'] if wrap else []),ub,'-o',exe])
        for k in range(4):
            q=S.run([str(exe),str(k)],capture_output=True)
            if wrap and k<2:assert q.returncode==0,(wrap,k,q.stderr)
            else:assert q.returncode!=0 and b'runtime error' in q.stderr,(wrap,k,q.stderr)
    return cs,wide

def signed(x):return ((x+(1<<63))%(1<<64))-(1<<63)
def trunc(n,d):return - (abs(n)//abs(d)) if (n<0)!=(d<0) else abs(n)//abs(d)

def model(k,a,b,d):
    if not 0<=k<=8 or d==0 or (k<7 and b):return ERR,None
    if k>=7:
        q=(a*b+d-1)//d
        if q>U64:return (0,(U64,1)) if k==7 else (ERR,None)
        return 0,(q,0)
    if k<5:
        if k in (1,3,4) and d>U32:return ERR,None
        q=((a+(d//2 if k in (2,3) else d-1))&U64)//d
        if k==4:q=(q*d)&U64
        return 0,(q,0)
    x=signed(a);div=signed(d)
    if not -(1<<31)<=div<1<<31:return ERR,None
    half=trunc(div,2)
    raw=x+half if (x>0)==(div>0) else x-half
    if k==5 and not MIN<=raw<=MAX:return ERR,None
    rounded=signed(raw)
    if rounded==MIN and div==-1:return ERR,None
    return 0,(trunc(rounded,div)&U64,0)

def mathematical(k,a,d):
    if k<5:
        q=(a+(d//2 if k in (2,3) else d-1))//d
        return q*d if k==4 else q
    x=signed(a);dv=signed(d)
    q=(abs(x)+abs(dv)//2)//abs(dv)
    return -q if (x<0)!=(dv<0) else q

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_math64_round_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f

def checked(f,k,a,b,d,il=32,ol=16,skew=0):
    raw=b'\x26'*16+struct.pack('<4Q',k,a,b,d)+b'\x99'*48
    i=C.create_string_buffer(raw);sent=b'\xb1'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes();olddeps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']];deps=olddeps[:];deps[2]=(ROOT/'validation/native-linux-wide-mul-div-stack-v2-20261224/candidate.hepta').read_bytes()
        objs=[td/f'{s}.o' for s in ('div32','div64','wide','adapter')]
        cold=[td/f'{s}_cold.o' for s in ('div32','div64','wide','adapter')]
        for raw,obj,repeat in zip([*deps,source],objs,cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        for obj,dep in zip(objs[:2],lock['hia_dependencies'][:2]):assert sha(obj.read_bytes())==dep['object_sha256']
        assert set(run(['nm','-u',objs[-1]]).decode().split()[1::2])==set(SYMS)
        rel=run(['readelf','-Wr',objs[-1]]).decode();assert rel.count('R_X86_64_PLT32')==5
        assert all(rel.count(s)==1 for s in SYMS)
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        fs=[link(s,*objs),link(s2,*cold),link(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        oldw,olda=td/'oldwide.o',td/'olda.o';make_obj(compiler,olddeps[2],oldw);make_obj(compiler,OLD.read_bytes(),olda);assert sha(oldw.read_bytes())==lock['hia_dependencies'][2]['object_sha256'];fs.append(link(td/'old.so',*objs[:2],oldw,olda))
        guard_rows=bytearray()
        def record(k,a,b,d,il=32,ol=16):
            status,v=model(k,a,b,d) if (il,ol)==(32,16) else (ERR,None)
            guard_rows.extend(struct.pack('<9Q',k,a,b,d,il,ol,status,*(v if v is not None else (0,0))))

        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(objs[-1])],capture_output=True)
        assert missing.returncode!=0 and all(s.encode() in missing.stderr for s in SYMS)
        wrong=source.replace(SYMS[0].encode()+b'(u64,u32)',SYMS[0].encode()+b'(u64,u64)')
        assert wrong!=source and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        orig,wide=refs(td)
        rng=random.Random(0xA0D)
        edges={0,1,2,3,U64,U64-1}
        for k in range(64):edges.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1) if 0<=v<=U64)
        edges=sorted(edges)
        ds=sorted(set(v for v in edges if 0<v<=U32))
        rows=[]
        for k in range(5):
            dvals=[v for v in edges if v] if k in (0,2) else ds
            rows.extend((k,a,0,d) for a,d in itertools.product(edges,dvals))
            rows.extend((k,rng.getrandbits(64),0,rng.randrange(1,(U64 if k in (0,2) else U32)+1)) for _ in range(10000))
        sedges={MIN,MIN+1,-3,-2,-1,0,1,2,3,MAX-1,MAX}
        for k in range(63):sedges.update(v for v in ((1<<k)-1,1<<k,(1<<k)+1,-(1<<k)-1,-(1<<k),-(1<<k)+1) if MIN<=v<=MAX)
        sds=sorted(v for v in sedges if -(1<<31)<=v<(1<<31) and v)
        srows=[(a,d) for a,d in itertools.product(sorted(sedges),sds)]
        srows.extend((rng.randrange(MIN,MAX+1),rng.randrange(-(1<<31),1<<31)) for _ in range(15000))
        for a,d in srows:
            if d:rows.extend((k,a&U64,0,d&U64) for k in (5,6))
        corners=(0,1,2,3,U32,U32+1,1<<63,U64-1,U64)
        wrows=[r for r in itertools.product(corners,repeat=3) if r[2]]
        wrows.extend((rng.getrandbits(64),rng.getrandbits(64),rng.randrange(1,U64+1)) for _ in range(20000))
        for a,b,d in wrows:rows.extend((k,a,b,d) for k in (7,8))
        digest=hashlib.sha256();counts=[0]*9;refused=[0]*9;math_diff=[0]*7
        for j,row in enumerate(rows):
            k,a,b,d=row;want=model(*row)
            for f in fs:assert checked(f,*row,skew=j%8)==want,(row,want)
            record(*row)
            if want[0]!=0:
                refused[k]+=1;continue
            counts[k]+=1;v=want[1][0]
            if k<5:
                for profile in orig[False]:assert profile[k](a,d)==v,row
                if v!=mathematical(k,a,d):math_diff[k]+=1
            elif k in (5,6):
                for profile in orig[k==6]:assert profile[5](signed(a),signed(d))&U64==v,row
                if signed(v)!=mathematical(k,a,d):math_diff[k]+=1
            elif k==7:
                for f in wide[0]:assert f(a,b,d)==v,row
            else:
                for f in wide[1]:assert f(a,b,d)==v,row
            digest.update(struct.pack('<6Q',*row,*want[1]))
        assert math_diff[5]==0
        assert model(0,U64,0,2)==(0,(0,0)) and mathematical(0,U64,2)==1<<63
        assert model(2,U64,0,2)==(0,(0,0)) and mathematical(2,U64,2)==1<<63
        assert model(5,MAX,0,2)==(ERR,None) and model(6,MAX,0,2)==(0,((-(1<<62))&U64,0))
        assert model(5,MIN&U64,0,U64)==model(6,MIN&U64,0,U64)==(ERR,None)
        other=0
        invalid=[(0,3,0,0),(1,3,0,1<<32),(3,3,0,1<<32),(4,3,0,1<<32),
                 (0,3,1,7),(5,3,0,0xffffffff),(6,3,0,1<<31),(7,3,1,0),(9,3,0,7)]
        for f in fs:
            for row in invalid:
                assert checked(f,*row)==(ERR,None);other+=1
                if f is fs[0]:record(*row)
            for il in (0,1,8,24,31,32,33,40):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(32,16):continue
                    assert checked(f,0,3,0,7,il,ol)==(ERR,None);other+=1
                    if f is fs[0]:record(0,3,0,7,il,ol)
        mutations=[
            (b'adjust:u64 = int.sub.wrap(fd,onef)',b'adjust:u64 = int.add.wrap(fd,onef)',(0,0,0,2)),
            (b'oneh:u64 = const() {"value":1}',b'oneh:u64 = const() {"value":2}',(2,1,0,2)),
            (b'same:bool = compare.eq(xpositive,dpositive)',b'same:bool = compare.ne(xpositive,dpositive)',(5,1,0,2)),
            (b'need:bool = bool.and(strict,notub)',b'need:bool = bool.or(strict,notub)',(6,MAX,0,2)),
            (b'addend:u64 = int.sub.wrap(vd,onev)',b'addend:u64 = int.add.wrap(vd,onev)',(7,0,1,2)),
            (b'full:bool = compare.eq(bits,zero)',b'full:bool = compare.ne(bits,zero)',(0,3,0,1<<32)),
        ]
        for j,(before,after,row) in enumerate(mutations):
            assert source.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,source.replace(before,after),m)
            f=link(td/f'm{j}.so',*objs[:-1],m)
            assert checked(f,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'guard_rows':len(guard_rows)//72,'guard_rows_sha256':sha(guard_rows),'old_wide_object_sha256':sha(oldw.read_bytes()),'old_adapter_object_sha256':sha(olda.read_bytes()),'status':'PASS','scope':'ordinary original math64 unsigned/signed rounding and wide ceil numerical helpers with explicit profile boundaries',
           'source_sha256':sha(source),'compiler_sha256':PIN,'dependency_object_sha256':[sha(o.read_bytes()) for o in objs[:-1]],
           'adapter_object_sha256':sha(objs[-1].read_bytes()),'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),
           'cold_objects_identical':True,'valid_rows_by_mode':counts,'valid_rows':sum(counts),
           'domain_refusal_rows_by_mode':refused,'domain_no_write_calls':sum(refused)*3,'other_no_write_calls':other,
           'original_mathematical_difference_rows_by_unsigned_signed_mode':math_diff,
           'original_unsigned_wrap_witness':{'input':[U64,2],'original_round_up_and_closest':0,'ideal':1<<63},
           'original_kernel_signed_wrap_witness':{'input':[MAX,2],'signed_result':-(1<<62),'ideal':1<<62},
           'original_profiles':'GCC O0/O2/UBSan strict and kernel signed plus generic/x86 wide C profiles',
           'strict_and_kernel_original_ub_process_failures':6,'kernel_wrap_original_ubsan_nonfailure_controls':2,
           'typed_external_relocations':{s:1 for s in SYMS},
           'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,'compiled_mutants_detected':len(mutations),
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
