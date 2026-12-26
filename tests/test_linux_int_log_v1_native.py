#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Pinned entire original int_log.c, real ordinary HIA ELF and independent Decimal table model."""
import argparse
import ctypes as C
import decimal
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import subprocess as S
import sys
import tempfile
from test_linux_int_pow_v1_native import sha, run, PIN, ERR

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'src/linux_int_log_v1.hepta'
REF=ROOT/'tests/linux_reference/int_log_locked'
LOCK=ROOT/'compatibility/native-linux-int-log-v1-linux-source-lock.json'
U32=(1<<32)-1
U64=(1<<64)-1

def verify_table():
    lock=json.loads(LOCK.read_text())
    assert lock['commit']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for item in lock['files']:
        b=(REF/item['path']).read_bytes()
        assert sha(b)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
    raw=(REF/'lib/math/int_log.c').read_text()
    locked=[int(v,16) for v in re.findall(r'0x[0-9a-f]+',raw.split('static const unsigned short logtable[256] = {')[1].split('};')[0])]
    with decimal.localcontext() as ctx:
        ctx.prec=80
        D=decimal.Decimal
        table=[int((D(256+i)/D(256)).ln()/D(2).ln()*65536+D('.5')) for i in range(256)]
    assert table==locked and len(table)==256
    assert run([sys.executable,ROOT/'tools/author_linux_int_log_v1.py'])==SRC.read_bytes()
    return table

def model(v,table):
    if v==0:return (0,0,2)
    # Independent indexing by decomposition into bit length and exact integer fraction.
    msb=v.bit_length()-1
    normalized=v*(1<<(31-msb))
    index=(normalized-(1<<31))//(1<<23)
    left=table[index]
    right=table[index+1] if index!=255 else 65536
    fractional=normalized%(1<<23)
    l2=msb*(1<<24)+left*256+fractional*(right-left)//32768
    return (l2,l2*646456993//(1<<31),0)

def native(compiler,source,out):
    obj=out.with_suffix('.o')
    obj.write_bytes(run([compiler],input=source,env={'PATH':''}))
    assert not run(['nm','-u',obj]).strip()
    assert 'Advanced Micro Devices X86-64' in run(['readelf','-Wh',obj]).decode()
    run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',out,obj])
    assert '(NEEDED)' not in run(['readelf','-Wd',out]).decode()
    lib=C.CDLL(str(out))
    a=lib.native_linux_int_log_v1
    a.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];a.restype=C.c_uint64
    p=lib.native_linux_intlog2_scalar_v1
    q=lib.native_linux_intlog10_scalar_v1
    for g in (p,q):g.argtypes=[C.c_uint32];g.restype=C.c_uint32
    return a,p,q,sha(obj.read_bytes()),sha(out.read_bytes())

def c_oracles(td):
    linux=td/'linux';asm=td/'asm';linux.mkdir();asm.mkdir()
    (linux/'types.h').write_text('#include <stdint.h>\ntypedef uint32_t u32; typedef uint64_t u64;\n_Static_assert(sizeof(unsigned int)==4,"u32");\n')
    (linux/'export.h').write_text('#define EXPORT_SYMBOL(x)\n')
    (linux/'bitops.h').write_text('#include <stdint.h>\nstatic inline int fls(uint32_t x){return x?32-__builtin_clz(x):0;}\n')
    (linux/'kernel.h').write_text('#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))\n#define unlikely(x) (x)\n')
    (linux/'int_log.h').write_bytes((REF/'include/linux/int_log.h').read_bytes())
    (asm/'bug.h').write_text('extern unsigned warnings;\n#define WARN_ON(x) ((x)?++warnings:0)\n')
    w=td/'warn.c';w.write_text('unsigned warnings; unsigned warn_get(void){return warnings;} void warn_clear(void){warnings=0;}\n')
    funcs=[]
    for name,flags in [('O0',['-O0']),('O2',['-O2']),('ubsan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
        so=td/(name+'.so')
        run(['gcc','-shared','-fPIC','-std=gnu11',*flags,'-I',td,REF/'lib/math/int_log.c',w,'-o',so])
        lib=C.CDLL(str(so))
        p,q,g,c=lib.intlog2,lib.intlog10,lib.warn_get,lib.warn_clear
        for f in (p,q):f.argtypes=[C.c_uint32];f.restype=C.c_uint32
        g.argtypes=[];g.restype=C.c_uint32;c.argtypes=[];c.restype=None
        funcs.append((p,q,g,c))
    return funcs

def checked(a,v,i=8,o=24,skew=0):
    imm=b'\x8b'*16+struct.pack('<Q',v)+b'\x93'*24
    src=C.create_string_buffer(imm)
    sent=b'\xac'*64
    dst=C.create_string_buffer(sent)
    pos=8+skew
    status=a(C.addressof(src)+16,i,C.addressof(dst)+pos,o)
    assert src.raw==imm+b'\0'
    if status!=0:
        assert dst.raw==sent+b'\0'
        return status,None
    assert dst.raw[:pos]==sent[:pos] and dst.raw[pos+24:]==sent[pos+24:]+b'\0'
    return status,struct.unpack_from('<3Q',dst.raw,pos)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--build',required=True,type=Path)
    args=ap.parse_args();compiler=args.compiler.resolve()
    assert sha(compiler.read_bytes())==PIN
    table=verify_table()
    args.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.build.resolve()) as tmp:
        td=Path(tmp);source=SRC.read_bytes()
        n,p,q,obj,so=native(compiler,source,td/'main.so')
        n2,p2,q2,obj2,so2=native(compiler,source,td/'cold.so')
        assert (obj,so)==(obj2,so2)
        refs=c_oracles(td)
        rows=set(range(65536))
        for exp in range(32):
            base=1<<exp
            for k in (0,1,2,3,-1,-2,-3):
                if 0<=base+k<=U32:rows.add(base+k)
            # Every table cell around boundary, midpoint and last input across each exponent.
            for idx in range(256):
                for numerator in (idx*2,idx*2+1,idx*2+2):
                    near=base+base*numerator//512
                    for off in (-1,0,1):
                        if 0<=near+off<=U32:rows.add(near+off)
        for k in range(10):
            if 10**k<=U32:
                rows.update(v for v in range(10**k-2,10**k+3) if 0<=v<=U32)
        rng=random.Random(0x109CEE)
        rows.update(rng.getrandbits(32) for _ in range(40000))
        transcript=hashlib.sha256()
        for j,v in enumerate(sorted(rows)):
            want=model(v,table)
            for a,b,warning,clear in refs:
                clear()
                assert a(v)==want[0] and b(v)==want[1] and warning()==want[2],v
            assert (p(v),q(v))==(p2(v),q2(v))==want[:2],v
            assert checked(n,v,skew=j%8)==checked(n2,v,skew=j%8)==(0,want),v
            transcript.update(struct.pack('<4I',v,*want))
        refusals=0
        for a in (n,n2):
            for il in (0,1,4,7,8,9,16,24):
                for ol in (0,1,8,16,23,24,25,32):
                    if (il,ol)==(8,24):continue
                    assert checked(a,123,il,ol)==(ERR,None);refusals+=1
            for bad in (1<<32,(1<<32)+1,1<<63,U64):
                assert checked(a,bad)==(ERR,None);refusals+=1
        packed0=sum(table[j]<<(16*j) for j in range(4))
        muts=[
            (f'packed_0_1:u64 = const() {{"value":{packed0}}}'.encode(),f'packed_0_1:u64 = const() {{"value":{packed0+1}}}'.encode(),1,2**31+2**30),
            (b'bits15:u64 = const() {"value":15}',b'bits15:u64 = const() {"value":16}',0xffffffff,1),
            (b'coefficient:u64 = const() {"value":646456993}',b'coefficient:u64 = const() {"value":600000000}',1000,0),
            (b'two:u64 = const() {"value":2}',b'two:u64 = const() {"value":1}',0,1),
        ]
        for i,(before,after,fail,ok) in enumerate(muts):
            assert source.count(before)==1
            bad,*_=native(compiler,source.replace(before,after),td/f'mutant{i}.so')
            assert checked(bad,fail)!=(0,model(fail,table)),(i,fail)
            assert checked(bad,ok)==(0,model(ok,table)),(i,ok)
        rec={'status':'PASS','scope':'ordinary Linux intlog2/intlog10 unsigned Q24 values and warning-result projection',
            'source_sha256':sha(source),'compiler_sha256':PIN,'object_sha256':obj,'shared_object_sha256':so,
            'valid_rows':len(rows),'table_values_independently_rounded_decimal_80_digits':256,
            'original_profiles':['GCC O0','GCC O2','GCC O2 UBSan'],'original_zero_warning_count_pair':2,
            'cold_objects_identical':True,'no_write_refusal_calls':refusals,'compiled_mutants_detected':len(muts),
            'transcript_sha256':transcript.hexdigest(),'production_integration':False}
    (args.build/'receipt.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
    print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
