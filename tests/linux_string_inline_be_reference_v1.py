#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""True original big-endian C inline wrapper profiles; native word byte order differs explicitly."""
from linux_string_native_v1 import ROOT,sha,run
import linux_string_inline_values_native_v1 as old
import argparse,json,random,struct,tempfile,os,shutil,subprocess
from pathlib import Path
BASE=ROOT/'validation/native-linux-string-inline-values-v1-20261224/report.json'
ALT=ROOT/'validation/native-linux-string-inline-stack-alt-v1-20261224/report.json'
def rows():
    rng=random.Random(20261224);r=[]
    for n in range(65):
        for off in range(8):
            r.append((0,n,off,0,bytes(64)))
            data=bytearray(64);data[(n-1) if n else 0]=rng.randrange(1,256);r.append((0,n,off,0,bytes(data)))
    for n in range(9):
        for v in [0,1,0x11223344,0x1122334455667788,2**64-1]+[rng.getrandbits(64) for _ in range(16)]:r.append((1,n,0,v,rng.randbytes(64)))
    pads=[0,9,10,11,12,13,32,160,65,0xff]
    for a0 in pads:
        for b in pads:r.append((2,0,0,0,bytes([a0,b,0])+rng.randbytes(61)))
    for i in range(256):
        n=rng.randrange(64);text=bytes(rng.choice([9,10,32,160,65,66,0xff]) for _ in range(n));r.append((2,0,i%8,0,text+b'\0'+rng.randbytes(63-n)))
    return r
def main():
    p=argparse.ArgumentParser()
    for x in ('sparc-root','qemu-sparc','qemu-sparc64','report'):p.add_argument('--'+x,type=Path,required=True)
    a=p.parse_args();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
    targets={32:a.qemu_sparc.resolve(),64:a.qemu_sparc64.resolve()}
    for w,key in [(32,'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'),(64,'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a')]:assert sha(targets[w].read_bytes())==key
    assert sha(BASE.read_bytes())=='ffe758915600cd8de83383ea5903f294a301fba0b508abc912751ce755b979ba' and sha(ALT.read_bytes())=='ee43068b61d1d6e49c7042625f7f28394b2ad90fffc207809998b1c1fc45775c'
    base=json.loads(BASE.read_text());alt=json.loads(ALT.read_text());assert base['profiles']==alt['profiles']
    exact=old.exact_original();assert sha(exact)==base['original_C_exact_parts_sha256']
    fixture=old.FIX.read_bytes();assert sha(fixture)==base['fixture_sha256']
    env=dict(os.environ,PATH=str(root/'usr/bin')+':/usr/bin:/bin',LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+6*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    r=rows();profiles=[];counts={}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'host.c').write_bytes(fixture);(d/'parts.inc').write_bytes(exact)
        for w in (32,64):
            rec=bytearray();le=bytearray();diff=words=unchanged=0
            for k,n,off,v,data in r:
                want,out=old.model(k,n,data,v,w)
                le+=struct.pack('<IIQ64sQ64s',k,n|(off<<8),v,data,want,out)
                if k==1:
                    width=w//8;word=(v%(1<<w)).to_bytes(width,'big');be=word*n+data[n*width:]
                    # Every original native word independently byte-reverses, untouched tail never changes.
                    assert be[:n*width]==b''.join(out[i:i+width][::-1] for i in range(0,n*width,width)) and be[n*width:]==out[n*width:]
                    words+=n;diff+=int(be!=out)
                else:be=out;unchanged+=1
                rec+=struct.pack('<IIQ64sQ64s',k,n|(off<<8),v,data,want,be)
            ref=next(x for x in base['profiles'] if x['width']==w and x['profile']=='O0')
            assert ref['rows']==len(r) and ref['input_sha256']==sha(le)
            counts[str(w)]=dict(rows=len(r),word_order_differing_rows=diff,word_count=words,other_unchanged_rows=unchanged,prior_LE_records_sha256=sha(le),BE_records_sha256=sha(rec))
            for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                data=bytearray(rec)
                if neg:data[80]^=1
                (d/'rows.bin').write_bytes(data)
                args=[gcc,f'-m{w}','-mcpu='+('v8' if w==32 else 'v9'),'-ffreestanding','-fno-builtin','-fno-strict-aliasing','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={len(r)}',*flags]
                run(*args,'host.c','-o','target',cwd=d,env=env)
                elf=(d/'target').read_bytes();hdr=run('readelf','-Wh',str(d/'target')).decode()
                assert elf.count(bytes(data))==1 and ('ELF64' if w==64 else 'ELF32') in hdr and 'big endian' in hdr
                proc=subprocess.run([str(targets[w]),str(d/'target')],capture_output=True)
                assert proc.returncode==(2 if neg else 0),(w,name,proc.returncode,proc.stderr)
                profiles.append(dict(width=w,profile=name,actual_rows=len(r),actual_exit=proc.returncode,elf_sha256=sha(elf),input_sha256=sha(data)));(d/'target').unlink()
    report=dict(status='PASS_ORIGINAL_C_BE_ONLY',prior_typed_receipt_sha256=sha(BASE.read_bytes()),prior_alt_receipt_sha256=sha(ALT.read_bytes()),original_header_git_blob=base['original_header_git_blob'],original_C_exact_parts_sha256=sha(exact),original_fixture_sha256=sha(fixture),gcc_sparc_sha256=sha(gcc.read_bytes()),qemu_sha256={str(w):sha(q.read_bytes()) for w,q in targets.items()},actual_profiles=profiles,per_width_word_byte_order=counts,actual_original_C_calls=sum(x['actual_rows'] for x in profiles if x['actual_exit']==0),actual_positive_profiles=6,actual_wrong_expected_controls=2,HIA_calls_this_run=0,scope='Actual original anonymous copied byte zero test/fixed literal strip on SPARC32 and SPARC64 big endian identical prior little-endian input and output. Original caller native-word fill differs by bytes reversed independently per 32/64 word, untouched tail exact; this is target original C only and not BE HIA. No actual memory region, security erase, pointer state, systems or kernel.',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(report['actual_original_C_calls'],counts)
if __name__=='__main__':main()
