#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0 OR MIT
"""All 8 x 8 x 8 integer type combinations of original numeric overflow macros."""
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
from test_linux_int_pow_v1_native import sha,run,PIN,ERR
from test_linux_integer_overflow_v1_native import source_c

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_mixed_integer_overflow_values_v1.hepta'
LOCK=ROOT/'compatibility/native-linux-mixed-integer-overflow-v1-linux-source-lock.json'
H='native_linux_wide_product_high_v1';L='native_linux_wide_product_low_v1'
U64=(1<<64)-1
TYPES=['uint8_t','uint16_t','uint32_t','uint64_t','int8_t','int16_t','int32_t','int64_t']

def verify_lock():
    lock=json.loads(LOCK.read_text());assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']+[lock['hia_dependency']]:
        b=(ROOT/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    return lock

def original_generated():
    base=source_c() # exact original macro bodies installed by first overflow suite
    bodies=[];names=[]
    for k,ta,tb,td in itertools.product(range(4),range(8),range(8),range(8)):
        op=('add','sub','mul','shl')[k];name=f'm_{k}_{ta}_{tb}_{td}'
        a,b,d=(TYPES[q] for q in (ta,tb,td))
        wrapping=f'*w=(u64)wrapping_{op}({d},aa,bb);' if k<3 else '*w=(u64)r;'
        bodies.append(f'static bool {name}(u64 a,u64 b,u64*out,u64*w){{{a} aa=({a})a;{b} bb=({b})b;{d} r;bool f=check_{op}_overflow(aa,bb,&r);*out=(u64)r;{wrapping}return f;}}')
        names.append(name)
    table='typedef bool (*fn)(u64,u64,u64*,u64*);\nstatic fn table[2048]={'+','.join(names)+'};\n'
    dispatch='bool mixed_dispatch(u32 k,u32 a,u32 b,u32 d,u64 x,u64 y,u64*out,u64*w){return table[((k*8+a)*8+b)*8+d](x,y,out,w);}\n'
    # source_c has uint32_t but no u32 alias as other wrappers don't require it.
    return base+'\ntypedef uint32_t u32;\n'+'\n'.join(bodies)+'\n'+table+dispatch

def refs(td):
    c=td/'original_generated.c';c.write_text(original_generated())
    fs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        p=td/(name+'.so');run(['gcc','-std=gnu11','-fPIC','-shared',*flags,c,'-o',p])
        f=C.CDLL(str(p)).mixed_dispatch
        f.argtypes=[C.c_uint32]*4+[C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64),C.POINTER(C.c_uint64)]
        f.restype=C.c_bool;fs.append(f)
    return fs,sha(c.read_bytes())

def width(t):return 8<<(t&3)
def limits(t):
    w=width(t)
    return (-(1<<(w-1)),(1<<(w-1))-1) if t>=4 else (0,(1<<w)-1)

def encode(v,t):
    w=width(t);lo=v&((1<<w)-1)
    if t>=4 and lo&(1<<(w-1)):lo-=1<<w
    return lo&U64

def val(bits,t):
    return bits-(1<<64) if t>=4 and bits>=(1<<63) else bits

def model(k,ta,tb,td,x,y):
    if k>3 or max(ta,tb,td)>7:return ERR,None
    a,b=val(x,ta),val(y,tb)
    if encode(a,ta)!=x or encode(b,tb)!=y:return ERR,None
    if k<3:
        math=(a+b,a-b,a*b)[k]
        lo,hi=limits(td)
        return 0,(encode(math,td),int(not lo<=math<=hi))
    valid=0<=b<width(td)
    s=b if valid else 0
    result=encode((x<<s)&U64,td)
    stored=val(result,td)
    over=not valid or a<0 or stored<0 or stored>>s!=a
    return 0,(result,int(over))

def make_obj(compiler,raw,obj):
    obj.write_bytes(run([compiler],input=raw,env={'PATH':''}))
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()

def link(path,*objs):
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs])
    assert '(NEEDED)' not in run(['readelf','-Wd',path]).decode()
    f=C.CDLL(str(path)).native_linux_mixed_integer_overflow_values_v1
    f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
    return f

def checked(f,row,il=48,ol=16,skew=0):
    raw=b'\x17'*16+struct.pack('<6Q',*row)+b'\x6e'*48
    i=C.create_string_buffer(raw);sent=b'\xd1'*64;o=C.create_string_buffer(sent);pos=8+skew
    status=f(C.addressof(i)+16,il,C.addressof(o)+pos,ol)
    assert i.raw==raw+b'\0'
    if status!=0:
        assert o.raw==sent+b'\0';return status,None
    assert o.raw[:pos]==sent[:pos] and o.raw[pos+16:]==sent[pos+16:]+b'\0'
    return status,struct.unpack_from('<2Q',o.raw,pos)

def edges(t):
    a,b=limits(t);w=width(t)
    vals={a,a+1,b,b-1,0,1,2,3,-1,-2,-3,1<<(w-1),(1<<(w-1))-1}
    for s in (7,8,15,16,31,32,63):
        vals.update((1<<s, (1<<s)-1, -(1<<s), -(1<<s)+1))
    return sorted(v for v in vals if a<=v<=b)

def shift_edges(t):
    a,b=limits(t)
    return sorted(v for v in set(edges(t)+[-2,-1,0,1,2,7,8,9,15,16,17,31,32,33,63,64,65]) if a<=v<=b)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve();assert sha(compiler.read_bytes())==PIN
    lock=verify_lock();args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as name:
        td=Path(name);source=SRC.read_bytes();dep=(ROOT/lock['hia_dependency']['path']).read_bytes()
        p,p2,a,a2=[td/f'{n}.o' for n in ('product','product_cold','adapter','adapter_cold')]
        for raw,obj in [(dep,p),(dep,p2),(source,a),(source,a2)]:make_obj(compiler,raw,obj)
        assert p.read_bytes()==p2.read_bytes() and a.read_bytes()==a2.read_bytes()
        assert sha(p.read_bytes())==lock['hia_dependency']['object_sha256']
        assert set(run(['nm','-u',a]).decode().split()[1::2])=={H,L}
        rel=run(['readelf','-Wr',a]).decode();assert rel.count('R_X86_64_PLT32')==2 and rel.count(H)==rel.count(L)==1
        s,s2,s3=[td/f'{n}.so' for n in ('linked','cold','reverse')]
        fs=[link(s,p,a),link(s2,p2,a2),link(s3,a2,p2)]
        assert s.read_bytes()==s2.read_bytes()
        missing=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(td/'missing.so'),str(a)],capture_output=True)
        assert missing.returncode!=0 and H.encode() in missing.stderr and L.encode() in missing.stderr
        wrong=source.replace(H.encode()+b'(u64,u64,u64)',H.encode()+b'(u64,u64,u32)')
        assert wrong!=source and S.run([str(compiler)],input=wrong,env={'PATH':''},capture_output=True).returncode!=0
        originals,generated_sha=refs(td)
        rng=random.Random(0x8484)
        counts=[0]*4;over=[0]*4;type_counts=[0]*8;wrapping=0
        digest=hashlib.sha256();i=0
        for k,ta,tb,dt in itertools.product(range(4),range(8),range(8),range(8)):
            va=edges(ta);vb=shift_edges(tb) if k==3 else edges(tb)
            # Every type combination, a deterministic boundary grid, and random full-domain values.
            rows=list(itertools.product(va,vb))
            rows.extend((rng.randint(*limits(ta)),rng.randint(*limits(tb))) for _ in range(16))
            for a0,b0 in rows:
                row=(k,ta,tb,dt,encode(a0,ta),encode(b0,tb));want=model(*row)
                assert want[0]==0
                for original in originals:
                    out=C.c_uint64();wr=C.c_uint64()
                    f=original(*row,C.byref(out),C.byref(wr))
                    assert (out.value,int(f))==want[1],(row,want,out.value,f)
                    if k<3:assert wr.value==want[1][0]
                for f in fs:assert checked(f,row,skew=i%8)==want,(row,want)
                counts[k]+=1;over[k]+=want[1][1];type_counts[dt]+=1
                if k<3:wrapping+=1
                i+=1;digest.update(struct.pack('<8Q',*row,*want[1]))
        witness=(0,3,7,3,0,U64)
        assert model(*witness)==(0,(U64,1))
        witness2=(2,4,0,5,encode(-128,4),255)
        assert model(*witness2)==(0,((-32640)&U64,0))
        bad=[(4,0,0,0,1,2),(0,8,0,0,1,2),(0,0,8,0,1,2),(0,0,0,8,1,2),(0,0,0,0,256,1),(0,4,0,0,255,1),(0,0,4,0,1,255)]
        refusals=0
        for f in fs:
            for row in bad:assert checked(f,row)==(ERR,None);refusals+=1
            for il in (0,1,8,32,47,48,49,64):
                for ol in (0,1,8,15,16,17,24,32):
                    if(il,ol)==(48,16):continue
                    assert checked(f,(0,0,1,2,7,3),il,ol)==(ERR,None);refusals+=1
        mutations=[
            (source,b'carry:bool = compare.lt(sum,sua)',b'carry:bool = compare.lt(sua,sum)',1,(0,3,3,3,U64,1)),
            (source,b'maxpos:u64 = int.sub.wrap(bit,one)',b'maxpos:u64 = int.add.wrap(bit,one)',1,(0,0,0,4,127,1)),
            (source,b'sign_over:bool = bool.and(unsigned_neg,nonzero)',b'sign_over:bool = bool.and(unsigned_neg,hnon)',1,witness),
            (source,b'below:bool = compare.lt(shb,w)',b'below:bool = compare.le(shb,w)',1,(3,0,0,0,7,8)),
            (source,b'extended:u64 = bit.or(nl,upper)',b'extended:u64 = bit.and(nl,upper)',1,(0,4,0,4,U64,0)),
            (dep,b'block done(dh:u64)\n  ret(dh)',b'block done(dh:u64)\n  zero_bad:u64 = const() {"value":0}\n  ret(zero_bad)',0,(2,3,3,3,U64,2)),
        ]
        for j,(raw,before,after,which,row) in enumerate(mutations):
            assert raw.count(before)==1
            m=td/f'm{j}.o';make_obj(compiler,raw.replace(before,after),m)
            os=[p,a];os[which]=m
            f=link(td/f'm{j}.so',*os)
            assert checked(f,row)!=model(*row)
        rec={'status':'PASS','scope':'ordinary mixed-width integer checked expression numerical results and flags only',
          'source_sha256':sha(source),'compiler_sha256':PIN,'generated_original_c_sha256':generated_sha,
          'dependency_object_sha256':sha(p.read_bytes()),'adapter_object_sha256':sha(a.read_bytes()),
          'linked_sha256':sha(s.read_bytes()),'reverse_link_sha256':sha(s3.read_bytes()),'cold_objects_identical':True,
          'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'type_combinations_per_operation':512,'type_operation_combinations':2048,
          'valid_rows_by_operation':counts,'valid_rows':sum(counts),'destination_type_rows':type_counts,'overflow_flag_rows_by_operation':over,
          'original_wrapping_value_checks':wrapping,
          'mixed_signed_unsigned_witnesses':{'u64_0_plus_i64_neg1_to_u64':[U64,1],'i8_neg128_times_u8_255_to_i16':[(-32640)&U64,0]},
          'typed_external_relocations':{H:'R_X86_64_PLT32',L:'R_X86_64_PLT32'},'missing_provider_link_refused':True,'typed_mismatch_compile_refused':True,
          'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(mutations),
          'transcript_sha256':digest.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
