#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""True SPARC big-endian original C differential on supplied public deterministic records."""
import argparse,ctypes,hashlib,importlib.util,json,os,random,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'tests/linux_taus113_supplied_values_native_v1.py';PREV=ROOT/'tests/linux_taus113_supplied_bytes_native_v1.py'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kw)
    if p.returncode:raise RuntimeError((p.returncode,p.stderr[-4000:]))
    return p.stdout
def main():
    ap=argparse.ArgumentParser()
    for name in ('compiler','sparc-root','qemu-sparc','qemu-sparc64','report'):ap.add_argument('--'+name,required=True,type=Path)
    a=ap.parse_args();comp=a.compiler.resolve();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14'
    assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
    qemu={32:a.qemu_sparc.resolve(),64:a.qemu_sparc64.resolve()}
    qpins={32:'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387',64:'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a'}
    assert all(sha(qemu[w].read_bytes())==qpins[w] for w in qemu)
    assert sha(BASE.read_bytes())=='5726bcf82205105d1caaefa2b40c7fda376be8cac38f1719733e1c25062c18cb' and sha(PREV.read_bytes())=='f9774d1fc477ca130e2084ba27abd6a60973692a94d3e80f1d1fc303cff66a9b'
    spec=importlib.util.spec_from_file_location('base',BASE);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);assert sha(comp.read_bytes())==m.COMPILER_SHA
    original=m.orig('lib/random32.c');step=m.function(original,b'u32 prandom_u32_state(');body=m.function(original,b'void prandom_bytes_state(')
    rng=random.Random(20261224);edge=[0,1,2,3,4,5,7,8,9,15,16,17,63,64,65,127,128,129,255,256,257,4093,4094,4095,4096]
    rows=[((0,0,0,0),n,q) for q in range(2) for n in edge]+[((m.MASK,)*4,n,q) for q in range(2) for n in edge]
    rows += [(tuple(rng.getrandbits(32) for _ in range(4)),n,q) for q in range(2) for n in range(129)]
    rows += [(tuple(rng.getrandbits(32) for _ in range(4)),rng.randrange(4097),i%2) for i in range(512)]
    rows=[(row,n) for row,n,q in rows if q==1];assert len(rows)==435
    src=(ROOT/'src/linux_taus113_supplied_bytes_v1.hepta').read_bytes();assert sha(src)=='9addceffbc9ca4f389397c605b17639ee4f65fde009e9440563ae7d12fb2bd01'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'original_bodies.inc').write_bytes(step+b'\n'+body+b'\n');fixture=ROOT/'tests/fixtures/linux_taus113_values_v1/bytes_be.c';(d/'host.c').write_bytes(fixture.read_bytes())
        obj=run(comp,input=src,env={'PATH':''});assert sha(obj)=='04e0d65ff06461f9db04a3950015cf0b3aaad6292911fd57a4d3a41a93b2e988';(d/'native.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'native.o','-o',d/'native.so')
        l=ctypes.CDLL(str(d/'native.so'));f=l.native_linux_taus113_supplied_bytes_v1;f.argtypes=[m.U,m.U,m.P,m.U,m.U];f.restype=m.U
        records=bytearray();generated=0;partial=0
        for row,n in rows:
            s=list(row);expected=bytearray();remain=n
            while remain:
                v,s=m.model_step(s);take=min(remain,4);expected+=v.to_bytes(4,'big' if take==4 else 'little')[:take];remain-=take
            want=struct.pack('<4I',*s)+expected
            b=ctypes.create_string_buffer(n+16);assert f(row[0]|row[1]<<32,row[2]|row[3]<<32,b,n+16,1)==0 and b.raw==want
            records+=struct.pack('<4IH',*row,n)+want;generated+=n;partial+=n%4!=0
        env=dict(os.environ);env['PATH']=str(root/'usr/bin')+':/usr/bin:/bin';env['LD_LIBRARY_PATH']=str(root/'usr/lib/x86_64-linux-gnu')
        profiles=[]
        for width in (32,64):
            flags=[f'-m{width}', '-mcpu='+('v8' if width==32 else 'v9'),'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static',f'-DTARGET_WIDTH={width}','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.']
            for name,opt,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                b=bytearray(records)
                if negative:b[18]^=1
                (d/'rows.bin').write_bytes(b)
                o=f'host_{width}_{name}.o';exe=f'probe_{width}_{name}'
                run(gcc,*flags,*opt,'-c','host.c','-o',o,cwd=d,env=env);run(gcc,*flags,o,'-o',exe,cwd=d,env=env)
                hdr=run('readelf','-Wh',d/exe).decode();assert ('ELF32' if width==32 else 'ELF64') in hdr and ('Sparc' in hdr or 'SPARC' in hdr) and 'big endian' in hdr
                # Exact embedded supplied input/expected sequence in final loaded read-only section.
                raw=(d/exe).read_bytes();assert raw.count(bytes(b))==1
                r=subprocess.run([str(qemu[width]),str(d/exe)],capture_output=True);assert r.returncode==(2 if negative else 0),(width,name,r.returncode,r.stderr)
                profiles.append({'width':width,'profile':name,'exit':r.returncode,'input_and_expected_sha256':sha(b),'object_sha256':sha((d/o).read_bytes()),'elf_sha256':sha(raw)})
        out={'schema':'ordinary-supplied-taus113-bytes-true-BE-original-v1','status':'PASS','linux_commit':'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d','source_file':m.PINS['lib/random32.c'],'original_bodies_sha256':sha(step+b'\n'+body+b'\n'),'native_object_sha256':sha(obj),'compiler_sha256':m.COMPILER_SHA,'gcc_sha256':sha(gcc.read_bytes()),'qemu_sha256':qpins,'host_fixture_sha256':sha(fixture.read_bytes()),'actual_BE_original_profiles':profiles,'rows_per_positive_profile':len(rows),'generated_bytes_per_profile':generated,'partial_tail_rows':partial,'native_calls':len(rows),'original_C_positive_calls':len(rows)*6,'input_and_expected_sha256':sha(records),'embedded_byte_count':len(records),'scope':'Actual SPARC32/64 BE ELF original C under pinned QEMU user mode, real in-target native-endian u32 object byte representation for full words, original little-endian tail. Independent HIA x86-64 ordinary explicit BE projection matched every same copied-number row; no native HIA SPARC claim or actual RNG/entropy/security/kernel/production.'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','rows':len(rows),'actual_BE_profiles':6,'negative_controls':2,'native_calls':len(rows),'generated_bytes':generated}))
if __name__=='__main__':main()
