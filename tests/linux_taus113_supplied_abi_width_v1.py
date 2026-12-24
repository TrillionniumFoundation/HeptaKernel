#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""True LP64 and ILP32 original deterministic copied-word differential, no entropy."""
import argparse,ctypes,hashlib,importlib.util,json,random,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
P=ROOT/'tests/linux_taus113_supplied_values_native_v1.py'
def sha(x):return hashlib.sha256(x).hexdigest()
def run(*a,**kw):
    p=subprocess.run([str(x) for x in a],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stderr[-4000:]))
    return p.stdout
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);ap.add_argument('--qemu-i386',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();qemu=a.qemu_i386.resolve();assert sha(qemu.read_bytes())=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
    assert sha(P.read_bytes())=='5726bcf82205105d1caaefa2b40c7fda376be8cac38f1719733e1c25062c18cb'
    spec=importlib.util.spec_from_file_location('previous',P);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    assert sha(comp.read_bytes())==m.COMPILER_SHA
    c,t,h=(m.orig(p) for p in m.PINS);step=m.function(c,b'u32 prandom_u32_state(');warmup=m.function(c,b'VISIBLE_IF_KUNIT void prandom_warmup(');seed=m.function(h,b'static inline void prandom_seed_state(');helper=m.function(h,b'static inline u32 __seed(')
    bodies=t[t.index(b'static const struct prandom_test1'):t.index(b'static struct kunit_case prandom_test_cases')]
    rng=random.Random(20261224);rows=[(0,0,0,0),(m.MASK,m.MASK,m.MASK,m.MASK),(1,7,15,127),(2,8,16,128)]+[tuple(rng.getrandbits(32) for i in range(4)) for j in range(8192)]
    seeds=list(range(256))+[0xffffffffffffffff,1<<63,1<<32]+[rng.getrandbits(64) for j in range(8192)]
    fixture=ROOT/'tests/fixtures/linux_taus113_values_v1/abi_width.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'host.c').write_bytes(fixture.read_bytes());(d/'seed_helper.inc').write_bytes(helper+b'\n');(d/'original_step.inc').write_bytes(step.replace(b'u32 prandom_u32_state(',b'static u32 original_step(',1)+b'\n');(d/'warmup.inc').write_bytes(b'#define VISIBLE_IF_KUNIT static\n'+warmup+b'\n');(d/'seed_body.inc').write_bytes(seed+b'\n');(d/'test_bodies.inc').write_bytes(bodies)
        inputs='static const u32 step_rows[][4]={\n'+''.join('{'+','.join(str(v)+'U' for v in row)+'},\n' for row in rows)+'};\nstatic const u64 seed_rows[]={\n'+''.join(str(v)+'ULL,\n' for v in seeds)+'};\n'
        (d/'input_rows.inc').write_text(inputs);canonical=None;profiles=[]
        for width in (64,32):
            target=['-m32','-ffreestanding','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if width==32 else ['-m64']
            for name,flags in [('O0',['-O0']),('O2',['-O2']),('strict_UB_trap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
                exe=d/f'original_{width}_{name}';run('cc',*target,'-std=gnu11','-fno-builtin','-I.','-ffile-prefix-map='+str(d)+'=.',*flags,'host.c','-o',exe.name,cwd=d)
                elf=run('readelf','-h',exe).decode();assert ('ELF32' if width==32 else 'ELF64') in elf and ('Intel 80386' if width==32 else 'Advanced Micro Devices X86-64') in elf
                out=run(qemu,exe) if width==32 else run(exe);assert len(out)==104*8+12+len(rows)*20+len(seeds)*16
                if canonical is None:canonical=out
                else:assert canonical==out,(width,name)
                profiles.append({'abi':width,'profile':name,'executable_sha256':sha(exe.read_bytes()),'transcript_sha256':sha(out),'bytes':len(out),'exit':0})
        assert canonical is not None
        for i in range(104):x,y=struct.unpack_from('<2I',canonical,8*i);assert x==y
        assert struct.unpack_from('<3I',canonical,104*8)==(104,0,76945)
        src=(ROOT/'src/linux_taus113_supplied_values_v1.hepta').read_bytes();assert sha(src)==m.SOURCE_SHA
        obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==m.OBJECT_SHA and obj==run(comp,input=src,env={'PATH':''});(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
        lib=ctypes.CDLL(str(d/'native.so'));x=lib.native_linux_taus113_supplied_step_v1;x.argtypes=[m.U,m.U,m.P,m.U];x.restype=m.U;y=lib.native_linux_taus113_supplied_seed_v1;y.argtypes=[m.U,m.P,m.U];y.restype=m.U
        pos=104*8+12
        for r in rows:
            b=ctypes.create_string_buffer(16);v=x(r[0]|r[1]<<32,r[2]|r[3]<<32,b,16);want,w=m.model_step(r);assert v==want and b.raw==struct.pack('<4I',*w)
            assert struct.pack('<I',v)+b.raw==canonical[pos:pos+20];pos+=20
        for seed in seeds:
            b=ctypes.create_string_buffer(16);assert y(seed,b,16)==0 and b.raw==struct.pack('<4I',*m.model_seed(seed));assert b.raw==canonical[pos:pos+16];pos+=16
        assert pos==len(canonical)
        out={'schema':'ordinary-deterministic-supplied-taus113-original-abi-width-v1','status':'PASS','previous_runner_sha256':sha(P.read_bytes()),'source_sha256':sha(src),'native_object_sha256':sha(obj),'original_linux_files':m.PINS,'original_test_body_assertions':104,'original_public_body_calls_per_profile':76945,'original_profiles':profiles,'qemu_i386_sha256':sha(qemu.read_bytes()),'initial_direct_ELF32_host_execution':'Exec format error; no direct native host execution claimed. Sequential strict original ABI test rerun with pinned actual QEMU-i386 user mode.','step_rows':len(rows),'seed_rows':len(seeds),'native_differential_calls':len(rows)+len(seeds),'input_rows_sha256':sha(inputs.encode()),'transcript_sha256':sha(canonical),'scope':'Actual ELF32 i386 original C executed under pinned QEMU user-mode and ELF64 x86-64 C directly, exact supplied numerical generator and explicit seed. Freestanding ILP32 host program emits its public fixture transcript with ordinary stdout. HIA ELF64 ordinary copied-byte candidate only; no ILP32 HIA claim, kernel RNG, entropy, cryptography or actual kernel.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','profiles':len(profiles),'bytes':len(canonical),'native_calls':out['native_differential_calls']}))
if __name__=='__main__':main()
