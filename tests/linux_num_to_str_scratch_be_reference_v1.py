#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""True original SPARC BE num_to_str value caller and scratch producer, prior HIA corpus."""
from linux_string_native_v1 import ROOT,sha,run
import linux_num_to_str_scratch_values_native_v1 as old
import argparse,json,random,struct,tempfile,os,shutil,subprocess
from pathlib import Path
BASE=ROOT/'validation/native-linux-num-to-str-scratch-v1-20261224/report.json'
ALT=ROOT/'validation/native-linux-num-to-str-scratch-stack-alt-v1-20261224/report.json'
def rows():
    rng=random.Random(20261224);r=[]
    vals=sorted(set([0,1,9,10,11,123,100000000,99999999999,2**64-1]+[10**k+j for k in range(1,20) for j in (-1,0,1) if 0<=10**k+j<2**64]))
    for v in vals:
        n=len(str(v))
        for size in (-1,0,n-1,n,n+1,32,64,0x7fffffff,0x80000000):
            for width in (0,1,n,n+1,32,64,0xffffffff):r.append((v,size,width))
    for _ in range(1024):r.append((rng.getrandbits(64),rng.randrange(65),rng.randrange(65)))
    return r
def main():
    p=argparse.ArgumentParser()
    for x in ('sparc-root','qemu-sparc','qemu-sparc64','report'):p.add_argument('--'+x,type=Path,required=True)
    a=p.parse_args();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
    targets={32:a.qemu_sparc.resolve(),64:a.qemu_sparc64.resolve()}
    for w,key in [(32,'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'),(64,'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a')]:assert sha(targets[w].read_bytes())==key
    assert sha(BASE.read_bytes())=='8af0fe8395cf3c5fc1019adc544f6c49ea85c6aaebd2cc3a8ff4b360d6a7d4b7' and sha(ALT.read_bytes())=='226a5f989b0c55706a9b8e3be56311930277711e8ab5919caae7f286cd5d6dc5'
    base=json.loads(BASE.read_text());alt=json.loads(ALT.read_text());assert base['profiles']==alt['profiles']
    exact=old.original();assert sha(exact)==base['original_exact_excerpts_sha256']
    fixture=old.FIX.read_bytes();assert sha(fixture)==base['fixture_sha256']
    fixture_be=fixture.replace(b'#define cpu_to_le16(x) ((u16)(x))',b'#define cpu_to_le16(x) __builtin_bswap16((u16)(x))')
    assert fixture_be!=fixture
    env=dict(os.environ,PATH=str(root/'usr/bin')+':/usr/bin:/bin',LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+8*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    r=rows();profiles=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'host.c').write_bytes(fixture_be);(d/'parts.inc').write_bytes(exact)
        for w in (32,64):
            rec=bytearray()
            for v,sz,wd in r:
                n,out,scr=old.output_and_scratch(v,sz,wd,w);assert n<=64
                rec+=struct.pack('<QIII68s28s',v,sz&0xffffffff,wd&0xffffffff,n,b'\xa5'*2+out+b'\xa5'*(66-len(out)),b'\xa5'*2+scr+b'\xa5'*(26-len(scr)))
            prior=next(x for x in base['profiles'] if x['width']==w and x['profile']=='O0')
            assert prior['rows']==len(r) and prior['input_sha256']==sha(rec)
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(rec)
                if neg:data[22]^=1
                (d/'rows.bin').write_bytes(data)
                args=[gcc,f'-m{w}','-mcpu='+('v8' if w==32 else 'v9'),'-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(r)}',*flags]
                run(*args,'host.c','-o','target',cwd=d,env=env)
                elf=(d/'target').read_bytes();hdr=run('readelf','-Wh',str(d/'target')).decode()
                assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in hdr and 'big endian' in hdr
                proc=subprocess.run([str(targets[w]),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,actual_rows=len(r),actual_exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)));(d/'target').unlink()
    report=dict(status='PASS_ORIGINAL_C_BE_ONLY',linux_revision=base['linux_revision'],original_exact_excerpts_sha256=sha(exact),original_whole_git_blob=base['original_whole_git_blob'],original_div64_git_blob=base['original_div64_git_blob'],prior_typed_receipt_sha256=sha(BASE.read_bytes()),prior_standalone_receipt_sha256=sha(ALT.read_bytes()),original_fixture_sha256=sha(fixture),derived_BE_fixture_sha256=sha(fixture_be),gcc_sparc_sha256=sha(gcc.read_bytes()),qemu_sha256={str(w):sha(q.read_bytes()) for w,q in targets.items()},actual_profiles=profiles,actual_original_C_calls=sum(x['actual_rows'] for x in profiles if x['actual_exit']==0),actual_positive_profiles=6,actual_wrong_expected_controls=2,native_HIA_calls_this_run=0,scope='Original numeric-only num_to_str on actual SPARC32 and SPARC64 big endian, complete anonymous output and independent original scratch producer bytes exact to previous HIA/native and prior x64/i386 input stream. Only CPU-to-LE16 value swap adaptation, exact original LP64 generic division macro. No original hidden stack state claim, no BE HIA, no actual kernel formatting/logs.',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(report['actual_original_C_calls'])
if __name__=='__main__':main()
