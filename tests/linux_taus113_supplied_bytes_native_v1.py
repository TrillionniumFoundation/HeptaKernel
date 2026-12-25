#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit deterministic supplied-word byte projection; exact original algorithm, copied-view only."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'tests/linux_taus113_supplied_values_native_v1.py'
SOURCE='9addceffbc9ca4f389397c605b17639ee4f65fde009e9440563ae7d12fb2bd01';OBJECT='04e0d65ff06461f9db04a3950015cf0b3aaad6292911fd57a4d3a41a93b2e988'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stderr[-4000:]))
    return p.stdout
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve()
    assert sha(BASE.read_bytes())=='5726bcf82205105d1caaefa2b40c7fda376be8cac38f1719733e1c25062c18cb'
    spec=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMPILER_SHA
    src=(ROOT/'src/linux_taus113_supplied_bytes_v1.hepta').read_bytes();assert sha(src)==SOURCE
    import sys
    assert run(sys.executable,ROOT/'tools/author_linux_taus113_supplied_bytes_v1.py','--check').decode().strip()==SOURCE
    original=m.orig('lib/random32.c');step=m.function(original,b'u32 prandom_u32_state(');body=m.function(original,b'void prandom_bytes_state(')
    pre=b'''#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint32_t u32;typedef uint8_t u8;
struct rnd_state {u32 s1,s2,s3,s4;};
#define BITS_PER_BYTE 8
#if ORDER == 0
static void put_word(u32 val,void *p){memcpy(p,&val,4);}
#else
static void put_word(u32 val,void *p){u8*b=p;for(unsigned i=0;i<4;i++)b[i]=(u8)(val>>(24-8*i));}
#endif
#define put_unaligned(v,p) put_word((v),(p))
'''
    def model(row,n,order):
        words=list(row);out=bytearray()
        while n:
            v,words=m.model_step(words);take=min(n,4);out+=v.to_bytes(4,'big' if order and take==4 else 'little')[:take];n-=take
        return struct.pack('<4I',*words)+out
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'original.c').write_bytes(pre+step+b'\n'+body+b'\n')
        def native(code,name,pin=None):
            obj=run(comp,input=code,env={'PATH':''});assert obj==run(comp,input=code,env={'PATH':''}) and (pin is None or sha(obj)==pin)
            p=d/(name+'.o');p.write_bytes(obj);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so)
            assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
            lib=ctypes.CDLL(str(so));f=lib.native_linux_taus113_supplied_bytes_v1;f.argtypes=[m.U,m.U,m.P,m.U,m.U];f.restype=m.U;return f,sha(obj),sha(so.read_bytes())
        f,ob,elf=native(src,'native',OBJECT)
        refs={0:[],1:[]};base=['cc','-std=gnu11','-fno-builtin','-ffile-prefix-map='+str(d)+'=.']
        for order in (0,1):
            for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
                so=d/f'original-{order}-{name}.so';run(*base,*flags,'-DORDER='+str(order),'-shared','-fPIC',d/'original.c','-o',so)
                lib=ctypes.CDLL(str(so));x=lib.prandom_bytes_state;x.argtypes=[ctypes.POINTER(m.State),m.P,ctypes.c_size_t];x.restype=None;refs[order].append(x)
        rng=random.Random(20261224);edge=[0,1,2,3,4,5,7,8,9,15,16,17,63,64,65,127,128,129,255,256,257,4093,4094,4095,4096]
        rows=[((0,0,0,0),n,q) for q in range(2) for n in edge]+[((m.MASK,)*4,n,q) for q in range(2) for n in edge]
        rows += [(tuple(rng.getrandbits(32) for _ in range(4)),n,q) for q in range(2) for n in range(129)]
        rows += [(tuple(rng.getrandbits(32) for _ in range(4)),rng.randrange(4097),i%2) for i in range(512)]
        stream=hashlib.sha256();generated=0;partial=0
        for row,n,q in rows:
            want=model(row,n,q);ab=row[0]|row[1]<<32;cd=row[2]|row[3]<<32
            b=ctypes.create_string_buffer(b'\xb7'*(n+48),n+48);ptr=ctypes.addressof(b)+16;assert f(ab,cd,ptr,n+16,q)==0 and b.raw==b'\xb7'*16+want+b'\xb7'*16
            for x in refs[q]:
                state=m.State(*row);out=ctypes.create_string_buffer(b'\xa6'*(n+32),n+32);x(ctypes.byref(state),ctypes.addressof(out)+16,n);assert bytes(state)+out.raw[16:16+n]==want and out.raw==b'\xa6'*16+want[16:]+b'\xa6'*16
            generated+=n;partial+=n%4!=0;stream.update(struct.pack('<4IHB',*row,n,q)+want)
        bad=[]
        for length,order in [(0,0),(15,0),(4113,0),(16,2),(16,(1<<64)-1),(4112,2)]:
            b=ctypes.create_string_buffer(b'\xd6'*4200,4200);assert f(1,2,ctypes.addressof(b)+8,length,order)==m.INVALID and b.raw==b'\xd6'*4200;bad.append([length,order])
        needle=b'effective_order:u64 = select(full,n_order,zero)';assert src.count(needle)==1
        wrong,wo,we=native(src.replace(needle,b'effective_order:u64 = select(full,n_order,n_order)'),'wrong-tail')
        row=(0x12345678,0x9abcdef0,0x87654321,0x0fedcba9);want=model(row,3,1);b=ctypes.create_string_buffer(19);assert wrong(row[0]|row[1]<<32,row[2]|row[3]<<32,b,19,1)==0 and b.raw[:16]==want[:16] and b.raw[16:]!=want[16:]
        dec=ROOT/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_linux_taus113_supplied_bytes_v1'};st=sm.analyze(d/'native.so',3);assert st['engineering_pass']==1
        guard=ROOT/'tests/fixtures/linux_taus113_values_v1/bytes_guard.c';(d/'guard.c').write_bytes(guard.read_bytes());run(*base,'-O2','-pthread','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
        g=json.loads(run(d/'guard'));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':10,'guard_faults':2},g
        out={'schema':'ordinary-supplied-deterministic-taus113-bytes-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_file':m.PINS['lib/random32.c'],'exact_step_sha256':sha(step),'exact_byte_body_sha256':sha(body),'original_host_adapter_sha256':sha(pre),'source_sha256':SOURCE,'native_object_sha256':ob,'native_elf_sha256':elf,'compiler_sha256':m.COMPILER_SHA,'rows':len(rows),'native_calls':len(rows),'original_C_calls':len(rows)*3,'generated_bytes':generated,'partial_tail_rows':partial,'transcript_sha256':stream.hexdigest(),'original_profiles':['actual_LP64_LE_O0/O2/UBSan','explicit_BE_value_store_projection_O0/O2/UBSan'],'malformed_no_write':bad,'wrong_tail_compiled':{'object_sha256':wo,'actual':b.raw[16:].hex(),'expected':want[16:].hex()},'conservative_stack':st,'actual_guard':g,'guard_source_sha256':sha(guard.read_bytes()),'guard_consumer_sha256':sha((d/'guard').read_bytes()),'scope':'Caller-owned copied ordinary numerical words and explicit output view exactly 16-byte LE next-state prefix plus 0..4096 deterministic bytes. Full u32 words explicit LE/BE projection (BE host adapter only, not a real BE target); original tail LE independently preserved. No real RNG, entropy, cryptographic use or kernel, actual security/state/production.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':len(rows),'native_calls':len(rows),'generated_bytes':generated,'partial_tail_rows':partial,'stack_bound':st['entries']['native_linux_taus113_supplied_bytes_v1']['old_engineering_formula_bytes']}))
if __name__=='__main__':main()
