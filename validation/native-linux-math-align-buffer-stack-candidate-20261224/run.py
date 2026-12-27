#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pure unsigned math.h and UAPI alignment macro instantiations."""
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
OLD=ROOT/'src/linux_math_align_values_v1.hepta'
SRC=Path(__file__).with_name('candidate.hepta')
LOCK=ROOT/'compatibility/native-linux-math-align-v1-linux-source-lock.json'
D='native_linux_div64_u64_scalar_v1';N='native_linux_div_u64_scalar_v1'
U32=(1<<32)-1;U64=(1<<64)-1

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    raw={}
    for item in lock['files']+lock['hia_dependencies']:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
        if 'upstream_path' in item:raw[item['upstream_path']]=b.decode()
    return lock,raw

def macro(h,n):
    lines=h[h.index('#define '+n+'('):].splitlines();out=[]
    for l in lines:
        out.append(l)
        if not l.endswith('\\'):break
    return '\n'.join(out)+'\n'

def reference_source():
    _,raw=verify_lock();h=raw['include/linux/math.h'];c=raw['include/uapi/linux/const.h']
    do_div=raw['include/asm-generic/div64.h'].split('#if BITS_PER_LONG == 64',1)[1].split('#elif BITS_PER_LONG == 32',1)[0]
    do_div=do_div[do_div.index('# define do_div('):]
    names=['__round_mask','round_up','round_down','DIV_ROUND_UP_POW2','roundup','rounddown','DIV_ROUND_DOWN_ULL','DIV_ROUND_UP_ULL','DIV_ROUND_CLOSEST_ULL']
    macros=''.join(macro(h,n) for n in names)
    for n in ('DIV_ROUND_UP','DIV_ROUND_CLOSEST'):
        line=next(l for l in h.splitlines() if l.startswith('#define '+n+' '))
        macros+=line+'\n'
    wrappers='''u64 f0(u64 x,u64 y){return round_up(x,y);}
u64 f1(u64 x,u64 y){return round_down(x,y);}
u64 f2(u64 x,u64 y){return DIV_ROUND_UP_POW2(x,y);}
u64 f3(u64 x,u64 y){return roundup(x,y);}
u64 f4(u64 x,u64 y){return rounddown(x,y);}
u64 f5(u64 x,u64 y){return __ALIGN_KERNEL(x,y);}
u64 f6(u64 x,u64 y){return DIV_ROUND_UP(x,y);}
u64 f7(u64 x,u64 y){return DIV_ROUND_CLOSEST(x,y);}
u64 f8(u64 x,u32 y){return DIV_ROUND_DOWN_ULL(x,y);}
u64 f9(u64 x,u32 y){return DIV_ROUND_UP_ULL(x,y);}
u64 f10(u64 x,u32 y){return DIV_ROUND_CLOSEST_ULL(x,y);}
u64 f11(u64 x,u64 y){return __ALIGN_KERNEL_MASK(x,y);}
'''
    return '#include <stdint.h>\ntypedef uint64_t u64;typedef uint32_t u32;\n'+c+'\n'+do_div+macros+wrappers

def refs(td):
    code=reference_source();f=td/'original.c';f.write_text(code)
    profiles=[]
    for n,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(n+'.so');run(['gcc','-std=gnu11','-fPIC','-shared',*flags,f,'-o',p])
        l=C.CDLL(str(p));fs=[]
        for k in range(12):
            fun=getattr(l,'f'+str(k));fun.argtypes=[C.c_uint64,C.c_uint32 if 8<=k<=10 else C.c_uint64];fun.restype=C.c_uint64;fs.append(fun)
        profiles.append(fs)
    ub=td/'ub.c'
    ub.write_text(code+'''#include <stdlib.h>
int main(int argc,char**argv){if(argc!=2)return 2;volatile u64 z=0;volatile u64 r;switch(atoi(argv[1])){case 2:r=f2(7,z);break;case 3:r=f3(7,z);break;case 4:r=f4(7,z);break;case 6:r=f6(7,z);break;case 7:r=f7(7,z);break;case 8:r=f8(7,z);break;case 9:r=f9(7,z);break;case 10:r=f10(7,z);break;default:return 3;}(void)r;return 0;}
''')
    exe=td/'ub';run(['gcc','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined',ub,'-o',exe])
    for k in (2,3,4,6,7,8,9,10):
        res=S.run([str(exe),str(k)],capture_output=True)
        assert res.returncode!=0 and b'runtime error' in res.stderr,(k,res.stderr)
    return profiles

def power2(x):return x!=0 and x&(x-1)==0
def model(k,x,y):
    if k>11:return ERR,None
    if k in (0,1,5,11):
        mask=y if k==11 else (y-1)&U64
        alignment=(mask+1)&U64 if k==11 else y
        flag=int(not power2(alignment))
        if k==0:v=(((x-1)&U64)|mask)+1
        elif k==1:v=x&(~mask&U64)
        else:v=((x+mask)&U64)&(~mask&U64)
        return 0,(v&U64,flag)
    if y==0 or (8<=k<=10 and y>U32):return ERR,None
    if k==2:return 0,(x//y+int(bool(x&(y-1))),int(not power2(y)))
    if k==4:return 0,(x-x%y,0)
    if k==8:return 0,(x//y,0)
    q=((x+(y//2 if k in (7,10) else y-1))&U64)//y
    return 0,((q*y if k==3 else q)&U64,0)

def math_value(k,x,y):
    if k==11:y=(y+1)&U64
    if k in (0,3,5,11):return ((x+y-1)//y)*y
    if k in (1,4):return (x//y)*y
    if k in (2,6,9):return (x+y-1)//y
    if k in (7,10):return (x+y//2)//y
    return x//y

def make_obj(compiler,src,obj):
    obj.write_bytes(run([compiler],input=src,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_math_align_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f

def checked(f,k,x,y,il=24,ol=16,skew=0):
    raw=b'\x1f'*16+struct.pack('<3Q',k,x,y)+b'\x8a'*48
    i=C.create_string_buffer(raw);sent=b'\x25'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock,_=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes();deps=[(ROOT/i['path']).read_bytes() for i in lock['hia_dependencies']]
        objs=[td/f'{n}.o' for n in ('div32','div64','adapter')]
        cold=[td/f'{n}_cold.o' for n in ('div32','div64','adapter')]
        for raw,obj,repeat in zip([*deps,source],objs,cold):
            make_obj(compiler,raw,obj);make_obj(compiler,raw,repeat);assert obj.read_bytes()==repeat.read_bytes()
        for obj,dep in zip(objs,lock['hia_dependencies']):assert sha(obj.read_bytes())==dep['object_sha256']
        assert set(run(['nm','-u',objs[-1]]).decode().split()[1::2])=={D,N}
        rel=run(['readelf','-Wr',objs[-1]]).decode()
        assert rel.count('R_X86_64_PLT32')==2 and rel.count(D)==1 and rel.count(N)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        fs=[link(s,*objs),link(s2,*cold),link(s3,*reversed(cold))]
        assert s.read_bytes()==s2.read_bytes()
        oldo=td/'old.o';make_obj(compiler,OLD.read_bytes(),oldo);fs.append(link(td/'old.so',*objs[:-1],oldo))
        guard_rows=bytearray()
        def record(k,x,y,il=24,ol=16):
            status,v=model(k,x,y) if (il,ol)==(24,16) else (ERR,None)
            guard_rows.extend(struct.pack('<8Q',k,x,y,il,ol,status,*(v if v is not None else (0,0))))

        miss=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(objs[-1])],capture_output=True)
        assert miss.returncode!=0 and D.encode() in miss.stderr and N.encode() in miss.stderr
        wrong=source.replace(N.encode()+b'(u64,u32)',N.encode()+b'(u64,u64)')
        assert wrong!=source and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals=refs(td)
        rng=random.Random(0xA119)
        edges={0,1,2,3,U64,U64-1}
        for i in range(64):edges.update(v for v in ((1<<i)-1,1<<i,(1<<i)+1) if 0<=v<=U64)
        edges=sorted(edges);short=[v for v in edges if 0<v<=U32]
        counts=[0]*12;flags=[0]*12;differences=[0]*12
        digest=hashlib.sha256()
        for k in range(12):
            ys=short if 8<=k<=10 else edges
            rows=[(x,y) for x,y in itertools.product(edges,ys) if model(k,x,y)[0]==0]
            for _ in range(5000):
                x=rng.getrandbits(64)
                if k in (0,1,2,5,11) and rng.randrange(2):
                    y=1<<rng.randrange(64)
                    if k==11:y-=1
                else:y=rng.getrandbits(32 if 8<=k<=10 else 64)
                if model(k,x,y)[0]==0:rows.append((x,y))
            for j,(x,y) in enumerate(rows):
                want=model(k,x,y);v,flag=want[1]
                for profile in originals:assert profile[k](x,y)==v,(k,x,y,v)
                for f in fs:assert checked(f,k,x,y,skew=j%8)==want,(k,x,y,v)
                counts[k]+=1;flags[k]+=flag
                if not flag and v!=math_value(k,x,y):differences[k]+=1
                record(k,x,y)
                digest.update(struct.pack('<5Q',k,x,y,v,flag))
        assert model(2,6,3)==(0,(3,1)) and math_value(2,6,3)==2
        assert model(0,U64,2)==(0,(0,0)) and math_value(0,U64,2)==1<<64
        assert model(7,U64,2)==(0,(0,0)) and math_value(7,U64,2)==1<<63
        refusals=0
        invalid=[(k,7,0) for k in (2,3,4,6,7,8,9,10)]+[(k,7,1<<32) for k in (8,9,10)]+[(12,7,1)]
        for f in fs:
            for row in invalid:
                assert checked(f,*row)==(ERR,None);refusals+=1
                if f is fs[0]:record(*row)
            for il in (0,1,8,16,23,24,25,32):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(24,16):continue
                    assert checked(f,0,7,3,il,ol)==(ERR,None);refusals+=1
                    if f is fs[0]:record(0,7,3,il,ol)
        mutations=[
            (b'inverse:u64 = bit.xor(om,all)',b'inverse:u64 = bit.and(om,all)',(1,7,4)),
            (b'good:bool = bool.and(nz,p2)',b'good:bool = bool.or(nz,p2)',(0,7,3)),
            (b'excess:bool = compare.ne(lowj,zeroj)',b'excess:bool = compare.eq(lowj,zeroj)',(2,7,4)),
            (b'multiple:u64 = int.mul.wrap(downq,rdy)',b'multiple:u64 = int.add.wrap(downq,rdy)',(4,100,7)),
            (b'oneh:u64 = const() {"value":1}',b'oneh:u64 = const() {"value":2}',(7,1,2)),
            (b'lost:bool = bool.and(narrow,large)',b'lost:bool = bool.or(narrow,large)',(8,7,3)),
            (b'branch plain done(x) other(k,x,y)',b'branch plain other(k,x,y) done(x)',(4,100,7)),
        ]
        for j,(before,after,row) in enumerate(mutations):
            assert source.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,source.replace(before,after),m)
            f=link(td/f'm{j}.so',*objs[:-1],m)
            assert checked(f,*row)!=model(*row)
        (args.build/'guard-rows.bin').write_bytes(guard_rows)
        rec={'guard_rows':len(guard_rows)//64,'guard_rows_sha256':sha(guard_rows),'old_adapter_object_sha256':sha(oldo.read_bytes()),'status':'PASS','scope':'ordinary original unsigned math.h alignment and ULL rounding pure value projections',
           'source_sha256':sha(source),'compiler_sha256':PIN,'dependency_object_sha256':[sha(x.read_bytes()) for x in objs[:-1]],'adapter_object_sha256':sha(objs[-1].read_bytes()),
           'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
           'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'valid_rows_by_mode':counts,'valid_rows':sum(counts),
           'raw_outside_power2_domain_rows_by_mode':flags,'documented_domain_mathematical_discrepancy_rows_by_mode':differences,
           'non_power2_raw_witness':{'mode':2,'input':[6,3],'original':3,'ideal':2},
           'unsigned_wrap_witness':{'round_up_UINT64_MAX_2':0,'ideal':1<<64},
           'original_zero_division_ubsan_process_controls':8,'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
           'typed_external_relocations':{D:1,N:1},'typed_mismatch_compile_refused':True,'missing_provider_link_refused':True,
           'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
