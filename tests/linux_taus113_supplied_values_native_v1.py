#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original noncryptographic deterministic public test bodies plus copied-word differential."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];REF=ROOT/'tests/linux_reference/taus113_values_locked'
PINS={
'lib/random32.c':('dad90219c3511d67d4390ae68e5080e4912e543b','fe8a3f3006001da36b4eed8a4ecb39e51a2afd8a29b9b1bf00c7f91e1daffb48'),
'lib/tests/random32_kunit.c':('0b4af2b09c011249e85b996aabb95597ed5ae19b','66f1566c78523d1e71a54bcdea4fe86ccc3f031c8472ef3e8b94a5764cc83178'),
'include/linux/prandom.h':('ff7dcc3fa1057ae4b9a871ff4938345ad8d360d3','6ea0da29077c11c6343c7713bbab3c3357d1bc004f2554bb8eb7f9dbe7c505e2')}
COMPILER_SHA='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';SOURCE_SHA='afff5b7f5400d1403013cc70687c4b791a9fc40d9d52bea774e1252a6121b21a';OBJECT_SHA='61fb7103904656b52f09003c891d13c23cccef62b4ac81aea107bfce766070e0'
MASK=(1<<32)-1;INVALID=1<<63;U=ctypes.c_uint64;P=ctypes.c_void_p
class State(ctypes.Structure):_fields_=[('s'+str(i),ctypes.c_uint32) for i in range(1,5)]
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(i) for i in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1200:],p.stderr[-3000:]))
    return p.stdout
def orig(name):
    b=(REF/name).read_bytes();assert (blob(b),sha(b))==PINS[name];return b
def function(raw,marker):
    at=raw.index(marker);return raw[at:raw.index(b'\n}',at)+2]
def model_step(words):
    out=[]
    for x,a,b,c,d in zip(words,[6,2,13,3],[13,27,21,12],[4294967294,4294967288,4294967280,4294967168],[18,2,7,13]):
        out.append((((x&c)<<d)^((((x<<a)&MASK)^x)>>b))&MASK)
    return out[0]^out[1]^out[2]^out[3],out
def model_seed(v):
    w=((v>>32)^(v<<10)^v)&MASK;return [w+m if w<m else w for m in (2,8,16,128)]
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    src=(ROOT/'src/linux_taus113_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE_SHA
    assert run(sys.executable,ROOT/'tools/author_linux_taus113_supplied_values_v1.py','--check').decode().strip()==SOURCE_SHA
    c,t,h=(orig(p) for p in PINS)
    step=function(c,b'u32 prandom_u32_state(');warmup=function(c,b'VISIBLE_IF_KUNIT void prandom_warmup(');seed=function(h,b'static inline void prandom_seed_state(');helper=function(h,b'static inline u32 __seed(')
    bodies=t[t.index(b'static const struct prandom_test1'):t.index(b'static struct kunit_case prandom_test_cases')];assert t.count(b'KUNIT_CASE(')==2
    host=(ROOT/'tests/fixtures/linux_taus113_values_v1/host.c').read_bytes()
    # Exact step and explicit seed body, only symbol/visibility adapter on copied local structs.
    pre=b'#include <stdint.h>\ntypedef uint32_t u32;typedef uint64_t u64;\nstruct rnd_state {u32 s1,s2,s3,s4;};\n'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'original.c').write_bytes(pre+helper+b'\n'+step.replace(b'u32 prandom_u32_state(',b'u32 original_step(',1)+b'\n'+seed.replace(b'static inline void prandom_seed_state(',b'void original_seed_state(',1)+b'\n')
        (d/'seed_helper.inc').write_bytes(helper+b'\n');(d/'warmup.inc').write_bytes(b'#define VISIBLE_IF_KUNIT static\n'+warmup+b'\n');(d/'test_bodies.inc').write_bytes(bodies);(d/'host.c').write_bytes(host)
        def native(raw,name,pin=None):
            b=run(comp,input=raw,env={'PATH':''});assert b==run(comp,input=raw,env={'PATH':''});assert pin is None or sha(b)==pin
            o=d/(name+'.o');o.write_bytes(b);so=d/(name+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
            lib=ctypes.CDLL(str(so));x=lib.native_linux_taus113_supplied_step_v1;x.argtypes=[U,U,P,U];x.restype=U;y=lib.native_linux_taus113_supplied_seed_v1;y.argtypes=[U,P,U];y.restype=U;return x,y,sha(b),sha(so.read_bytes())
        nx,ny,ob,elf=native(src,'native',OBJECT_SHA);profiles=[];refs=[];canonical=None
        base=['cc','-std=gnu11','-fno-builtin','-I.','-ffile-prefix-map='+str(d)+'=.']
        for name,flags in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
            so='original-'+name+'.so';run(*base,*flags,'-shared','-fPIC','original.c','-o',so,cwd=d)
            lib=ctypes.CDLL(str(d/so));x=lib.original_step;x.argtypes=[ctypes.POINTER(State)];x.restype=ctypes.c_uint32;y=lib.original_seed_state;y.argtypes=[ctypes.POINTER(State),U];y.restype=None;refs.append((x,y))
            for variant in ('original','native'):
                exe=variant+'-'+name;run(*base,*flags,'-DHOST_NATIVE='+str(int(variant=='native')),'host.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so,*(['-l:native.so'] if variant=='native' else []),'-o',exe,cwd=d)
                if variant=='native':assert re.search(rb'\bU native_linux_taus113_supplied_step_v1$',run('nm','-D',d/exe),re.M)
                out=run(d/exe);assert out.splitlines()[-1].startswith(b'SUMMARY ');n,f,calls=map(int,out.splitlines()[-1].split()[1:]);assert f==0
                if canonical is None:canonical=out
                else:assert out==canonical
                profiles.append({'name':exe,'assertions':n,'calls':calls,'exit':0,'transcript_sha256':sha(out)})
        rng=random.Random(20261224);rows=[(0,0,0,0),(MASK,MASK,MASK,MASK),(1,7,15,127),(2,8,16,128)]+[tuple(rng.getrandbits(32) for i in range(4)) for j in range(8192)]
        seeds=list(range(256))+[0xffffffffffffffff,1<<63,1<<32]+[rng.getrandbits(64) for j in range(8192)]
        def checked(f,args,expected,ret):
            b=ctypes.create_string_buffer(b'\x97'*48,48);z=ctypes.addressof(b)+16;assert f(*args,z,16)==ret;assert b.raw==b'\x97'*16+struct.pack('<4I',*expected)+b'\x97'*16
        digest=hashlib.sha256()
        for row in rows:
            v,words=model_step(row);ab=row[0]|row[1]<<32;cd=row[2]|row[3]<<32;checked(nx,(ab,cd),words,v)
            for x,y in refs:
                state=State(*row);assert x(ctypes.byref(state))==v and bytes(state)==struct.pack('<4I',*words)
            digest.update(struct.pack('<9I',*row,*words,v))
        for v in seeds:
            want=model_seed(v);checked(ny,(v,),want,0)
            for x,y in refs:
                state=State();y(ctypes.byref(state),v);assert bytes(state)==struct.pack('<4I',*want)
            digest.update(struct.pack('<Q4I',v,*want))
        no_write=[]
        for size in [0,1,15,17,32]:
            for f,args in [(nx,(1,2)),(ny,(3,))]:
                b=ctypes.create_string_buffer(b'\xa6'*48,48);assert f(*args,ctypes.addressof(b)+8,size)==INVALID and b.raw==b'\xa6'*48;no_write.append(size)
        needle=b'a1:u32 = const() {"value":6}';assert src.count(needle)==1;wx,wy,wo,we=native(src.replace(needle,b'a1:u32 = const() {"value":5}'),'wrong-step');r=(0x12345678,0x9abcdef0,0x87654321,0x0fedcba9);v,w=model_step(r);b=ctypes.create_string_buffer(16);got=wx(r[0]|r[1]<<32,r[2]|r[3]<<32,b,16);assert got!=v and b.raw!=struct.pack('<4I',*w)
        stack_source=ROOT/'tests/linux_priority_arrays_stack_v1.py';assert sha(stack_source.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
        spec=importlib.util.spec_from_file_location('ordinary_stack',stack_source);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);m.NAMES={'native_linux_taus113_supplied_step_v1','native_linux_taus113_supplied_seed_v1'}
        static=m.analyze(d/'native.so',3);assert static['engineering_pass']==2 and static['engineering_hold']==0
        guard_src=ROOT/'tests/fixtures/linux_taus113_values_v1/guard.c';(d/'guard.c').write_bytes(guard_src.read_bytes())
        run(*base,'-O2','-pthread','guard.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:native.so','-o','guard',cwd=d)
        gd=json.loads(run(d/'guard'));assert gd=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':4,'guard_faults':2}
        receipt={'schema':'ordinary-supplied-deterministic-taus113-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','original_files':{p:{'git_blob':v[0],'sha256':v[1]} for p,v in PINS.items()},'exact_step_sha256':sha(step),'exact_warmup_sha256':sha(warmup),'exact_explicit_seed_sha256':sha(seed),'exact_test_bodies_sha256':sha(bodies),'source_sha256':SOURCE_SHA,'object_sha256':ob,'elf_sha256':elf,'compiler_sha256':COMPILER_SHA,'original_test_bodies':2,'profiles':profiles,'step_rows':len(rows),'explicit_seed_rows':len(seeds),'native_differential_calls':len(rows)+len(seeds),'original_C_differential_calls':3*(len(rows)+len(seeds)),'full_transcript_sha256':digest.hexdigest(),'short_or_wrong_extent_no_write':no_write,'wrong_recurrence':{'expected_word':v,'actual_word':got,'actual_state':b.raw.hex(),'object_sha256':wo},'guard':gd,'static_stack':static,'stack_decoder_sha256':sha(stack_source.read_bytes()),'guard_source_sha256':sha(guard_src.read_bytes()),'guard_consumer_sha256':sha((d/'guard').read_bytes()),'scope':'Ordinary supplied explicit numerical records only; exactly 16-byte caller-owned output with explicit little-endian representation. Noncryptographic deterministic generator for public simulation fixtures; no entropy, cryptographic/security use, real RNG, CPU state, devices, kernel or production. Original full-state seeding never executed. Original two public KUnit bodies run on host adapter, not stock kernel KUnit.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','assertions_per_profile':profiles[0]['assertions'],'original_calls_per_profile':profiles[0]['calls'],'step_rows':len(rows),'seed_rows':len(seeds)}))
if __name__=='__main__':main()
