#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual big-endian SPARC32/64 original C decimal scratch, fixed prior HIA corpus."""
from linux_string_native_v1 import ROOT,sha,run
import linux_put_dec_reverse_values_native_v1 as rev
import linux_put_dec_full_values_native_v1 as full
import linux_num_to_str_native_v1 as num
import argparse,hashlib,json,struct,tempfile,random,subprocess,os,shutil
from pathlib import Path
PINS={
'reverse':('validation/native-linux-put-dec-reverse-v1-20261224/report.json','c53cf0e4a34077a36e38fc22718dc4f104d566519407b8f9036c58853650ca9c'),
'full':('validation/native-linux-put-dec-full-v1-20261224/report.json','073ebc6c7c0a147d15c7da19e9acad79e2c5eab02dd089ec816b98ee22243f25')}
def reverse_records(w):
    rng=random.Random(20261224)
    values=sorted(set(list(range(100))+[10**i+j for i in range(1,9) for j in range(-4,5) if 0<=10**i+j<=99999999]+[rng.randrange(100000000) for _ in range(2048)]))
    small=sorted(set([v for v in values if v<10000]+[rng.randrange(10000) for _ in range(512)]))
    rows=[(v,m) for m,vals in ((0,values),(1,values),(2,small)) for v in vals if m in (0,1 if w==64 else 2)]
    b=bytearray()
    for v,m in rows:
        n,word=rev.expect(v,m);b+=struct.pack('<IBB18s',v,m,n,b'\xa5'*2+word+b'\xa5'*(16-len(word)))
    return bytes(b),len(rows)
def full_records(w):
    rng=random.Random(20261224)
    values=sorted(set(list(range(100))+[10**i+j for i in range(1,20) for j in range(-4,5) if 0<=10**i+j<2**64]+[2**64-1-i for i in range(128)]+[rng.getrandbits(64) for _ in range(2048)]+[rng.randrange(10**12-10**8)+10**8 for _ in range(512)]))
    helpers=sorted(set(list(range(100))+[10000*i+j for i in (1,2,99,100,101,65535,112552) for j in range(-3,4) if 0<=10000*i+j<=1125520955]+[1125520955-i for i in range(64)]+[rng.randrange(1125520956) for _ in range(1024)]))
    rows=[(v,0) for v in values]+([(v,1) for v in helpers] if w==32 else [])
    b=bytearray()
    for v,m in rows:
        n,word=full.expect(v,w,m);b+=struct.pack('<QBI34s',v,m,n,b'\xa5'*2+word+b'\xa5'*(32-len(word)))
    return bytes(b),len(rows)
def main():
    p=argparse.ArgumentParser()
    for x in ('sparc-root','qemu-sparc','qemu-sparc64','report'):p.add_argument('--'+x,type=Path,required=True)
    a=p.parse_args();root=a.sparc_root.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';assert sha(gcc.read_bytes())=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee'
    targets={32:a.qemu_sparc.resolve(),64:a.qemu_sparc64.resolve()}
    for w,key in [(32,'540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'),(64,'d16fd1b5b95cbe0ad638c0a3fd74c4ae0cc8085a4dd8aba11eb526d721ec266a')]:assert sha(targets[w].read_bytes())==key
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+6*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    raw=num.DIV.read_bytes();assert sha(raw)==num.DIV_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==num.DIV_BLOB
    j=raw.index(b'# define do_div(n,base)');macro=raw[j:raw.index(b'\n\n#elif',j)];assert b'uint64_t' in macro
    env=dict(os.environ,PATH=str(root/'usr/bin')+':/usr/bin:/bin',LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
    profiles=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for key,mod,gen,code in [('reverse',rev,reverse_records,rev.original()),('full',full,full_records,full.original_full())]:
            pth,pin=PINS[key];old=(ROOT/pth).read_bytes();assert sha(old)==pin;prior=json.loads(old)
            original_fixture=mod.FIX.read_bytes()
            fixture=original_fixture.replace(b'#define cpu_to_le16(x) ((u16)(x))',b'#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__\n#define cpu_to_le16(x) __builtin_bswap16((u16)(x))\n#else\n#define cpu_to_le16(x) ((u16)(x))\n#endif')
            if key=='full':
                start=fixture.index(b'#define do_div(');end=fixture.index(b'\n',start);fixture=fixture[:start]+macro+fixture[end:]
                # Original whole LP64 macro, exact bytes in generated adapter.
                assert fixture.count(macro)==1
            assert fixture!=original_fixture
            (d/'host.c').write_bytes(fixture);(d/'parts.inc').write_bytes(code)
            assert sha(code)==prior['original_excerpts_sha256']
            for arch,w in [('SPARC32',32),('SPARC64',64)]+([('x64',64)] if key=='full' else []):
                data,n=gen(w);matches=[r for r in prior['profiles'] if r['width']==w and r['profile']=='O0'];assert len(matches)==1 and matches[0]['actual_rows']==n and matches[0]['input_sha256']==sha(data)
                for name,flags,neg in [('O0',['-O0'],False),('O2',['-O2'],False),('UBtrap',['-O2','-fsanitize=undefined','-fsanitize-undefined-trap-on-error'],False),('wrong_expected',['-O2'],True)]:
                    b=bytearray(data)
                    if neg:b[8 if key=='reverse' else 15]^=1
                    (d/'rows.bin').write_bytes(b)
                    args=[gcc if arch.startswith('SPARC') else 'cc',f'-m{w}','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-ffile-prefix-map='+str(d)+'=.',f'-DTARGET_WIDTH={w}',f'-DROWS={n}',*flags]+(['-mcpu='+('v8' if w==32 else 'v9')] if arch.startswith('SPARC') else [])
                    run(*args,'host.c','-o','target',cwd=d,env=env if arch.startswith('SPARC') else None)
                    elf=(d/'target').read_bytes();hdr=run('readelf','-Wh',str(d/'target')).decode()
                    assert elf.count(bytes(b))==1 and ('ELF64' if w==64 else 'ELF32') in hdr and ('big endian' if arch.startswith('SPARC') else 'little endian') in hdr
                    proc=subprocess.run([str(targets[w]),str(d/'target')] if arch.startswith('SPARC') else [str(d/'target')],capture_output=True)
                    assert proc.returncode==(2 if neg else 0),(key,arch,name,proc.returncode,proc.stderr)
                    profiles.append(dict(suite=key,target=arch,width=w,profile=name,rows=n,actual_exit=proc.returncode,original_fixture_sha256=sha(original_fixture),derived_fixture_sha256=sha(fixture),original_excerpts_sha256=sha(code),actual_elf_sha256=sha(elf),input_sha256=sha(b)))
                    (d/'target').unlink()
        assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000
    report=dict(status='PASS_ORIGINAL_C_ABI_ENDIAN_ONLY',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',prior_HIA_and_original_receipts=PINS,original_do_div_macro_sha256=sha(macro),original_div64_whole_git_blob=num.DIV_BLOB,original_div64_whole_sha256=num.DIV_SHA,gcc_sparc_sha256=sha(gcc.read_bytes()),qemu_sha256={str(w):sha(q.read_bytes()) for w,q in targets.items()},actual_profiles=profiles,original_C_actual_calls=sum(r['rows'] for r in profiles if r['actual_exit']==0),actual_positive_profiles=sum(r['actual_exit']==0 for r in profiles),actual_negative_profiles=sum(r['actual_exit']==2 for r in profiles),HIA_calls_this_run=0,scope='Original reverse decimal numerical scratch on SPARC32/64 BE with exact byte-swapped U16 pair CPU-to-LE value shim, and full LP64 actual original generic do_div macro on SPARC64 BE and x64 LE. Prior input records and complete output/poison expectations exact previous HIA receipt. No target BE HIA claim, no actual kernel formatting, logs or system.',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print({k:report[k] for k in ('original_C_actual_calls','actual_positive_profiles','actual_negative_profiles')})
if __name__=='__main__':main()
